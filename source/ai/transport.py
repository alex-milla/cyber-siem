"""Funciones puras del transporte IA (sin red): URLs, tokens, ventana, JSON, razonamiento, errores.

Basado en las reglas de `md/llm-api.md`: normalización de la Base URL, presupuesto
de contexto, limpieza de razonamiento, extracción robusta de JSON y traducción de
errores HTTP a mensajes accionables.
"""
from __future__ import annotations

import json
import math
import re
from typing import Any
from urllib.parse import quote, urlparse

CLOUD_HOSTS = {
    "api.openai.com", "api.mistral.ai", "generativelanguage.googleapis.com",
    "integrate.api.nvidia.com", "api.meta.ai", "api.anthropic.com", "ollama.com",
    "openai.azure.com",
}
DEFAULT_BASE = {
    "openai": "https://api.openai.com",
    "mistral": "https://api.mistral.ai",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai",
    "nvidia": "https://integrate.api.nvidia.com/v1",
    "meta": "https://api.meta.ai/v1",
    "anthropic": "https://api.anthropic.com",
    "ollama": "http://localhost:11434",
    "ollama_cloud": "https://ollama.com",
}
DEFAULT_MODELS = {
    "openai": "gpt-4o-mini",
    "mistral": "mistral-large-latest",
    "gemini": "gemini-2.5-flash",
    "nvidia": "meta/llama-3.3-70b-instruct",
    "meta": "muse-spark-1.3",
    "ollama": "llama3.1",
    "ollama_cloud": "gpt-oss:120b",
    "anthropic": "claude-3-5-sonnet-20241022",
}
PROVIDERS = (
    "custom", "openai", "mistral", "gemini", "nvidia", "meta",
    "ollama", "ollama_cloud", "anthropic", "azure",
)
PROVIDER_LABELS = {
    "custom": "Local / compatible OpenAI (llama.cpp, LM Studio, vLLM, Unsloth)",
    "openai": "OpenAI",
    "mistral": "Mistral",
    "gemini": "Google Gemini (endpoint compatible OpenAI)",
    "nvidia": "NVIDIA NIM",
    "meta": "Meta Muse",
    "ollama": "Ollama (nativo, fallback OpenAI)",
    "ollama_cloud": "Ollama Cloud (nativo)",
    "anthropic": "Anthropic",
    "azure": "Azure OpenAI",
}
REASONING_FAMILIES = ("qwen3", "deepseek", "lfm", "gpt-oss", "magistral", "glm", "kimi", "phi-4-reasoning", "granite")

_VERSIONED_RE = re.compile(r"/v\d+[a-z0-9]*(?:/openai)?$", re.I)
_THINK_RE = re.compile(r"<think(?:ing)?>\s*(.*?)\s*</think(?:ing)?>", re.I | re.S)


# --------------------------------------------------------------------------- URLs


def normalize_base(provider: str, api_url: str) -> str:
    """Base URL normalizada (raíz del servidor; Gemini se normaliza a /v1beta/openai)."""
    url = (api_url or "").strip().rstrip("/")
    if provider == "gemini":
        if not url or url == "https://generativelanguage.googleapis.com" or url.endswith("/v1beta/openai"):
            return "https://generativelanguage.googleapis.com/v1beta/openai"
        return url
    return url or DEFAULT_BASE.get(provider, "")


def openai_chat_endpoints(provider: str, api_url: str) -> list[str]:
    """URLs candidatas de chat completions OpenAI-compatibles (en orden)."""
    base = normalize_base(provider, api_url)
    if not base:
        return []
    if base.lower().endswith("/chat/completions"):
        return [base]
    if provider in ("custom", "ollama"):
        if _VERSIONED_RE.search(base):
            return [base + "/chat/completions"]
        return [base + "/v1/chat/completions", base + "/chat/completions"]
    if provider in ("openai", "mistral", "gemini", "nvidia", "meta"):
        if _VERSIONED_RE.search(base):
            return [base + "/chat/completions"]
        return [base + "/v1/chat/completions"]
    return [base + "/v1/chat/completions", base + "/chat/completions"]


def ollama_native_base(host: str) -> str:
    """Raíz del servidor Ollama quitando sufijos sobrantes (/api/chat, /v1...)."""
    base = (host or "").strip().rstrip("/")
    for suffix in ("/api/chat", "/api/tags", "/api", "/v1/chat/completions", "/v1"):
        if base.lower().endswith(suffix):
            base = base[: -len(suffix)]
            break
    return base or DEFAULT_BASE["ollama"]


def anthropic_endpoint(api_url: str) -> str:
    base = (api_url or DEFAULT_BASE["anthropic"]).strip().rstrip("/")
    if base.endswith("/v1/messages"):
        return base
    if base.endswith("/v1"):
        return base + "/messages"
    return base + "/v1/messages"


def azure_endpoint(api_url: str, deployment: str, api_version: str = "2024-02-15-preview") -> str:
    base = (api_url or "").strip().rstrip("/")
    if not base:
        raise ValueError("Azure OpenAI necesita la Base URL del recurso")
    if "/openai/deployments/" in base and base.endswith("/chat/completions"):
        sep = "&" if "?" in base else "?"
        return base if "api-version=" in base else f"{base}{sep}api-version={api_version}"
    return f"{base}/openai/deployments/{quote(deployment or '')}/chat/completions?api-version={api_version}"


def model_list_endpoints(provider: str, api_url: str) -> list[str]:
    """URLs candidatas para listar modelos."""
    if provider == "azure":
        return []  # Azure usa deployments, no publica listado estándar
    if provider in ("ollama", "ollama_cloud"):
        base = DEFAULT_BASE["ollama_cloud"] if provider == "ollama_cloud" and not api_url else (api_url or DEFAULT_BASE["ollama"])
        return [ollama_native_base(base) + "/api/tags", base.rstrip("/") + "/v1/models"]
    if provider == "anthropic":
        ep = anthropic_endpoint(api_url)
        return [ep[: -len("/messages")] + "/models"]
    base = normalize_base(provider, api_url)
    if not base:
        return []
    if base.lower().endswith("/chat/completions"):
        base = base[: -len("/chat/completions")]
    if _VERSIONED_RE.search(base):
        return [base + "/models"]
    if provider in ("openai", "mistral", "gemini", "nvidia", "meta"):
        return [base + "/v1/models"]
    return [base + "/v1/models", base + "/models"]


def is_cloud_host(url: str) -> bool:
    host = (urlparse(url or "").hostname or "").lower()
    return any(host == h or host.endswith("." + h) for h in CLOUD_HOSTS)


def is_public_provider(provider: str, api_url: str) -> bool:
    """True si el proveedor es un servicio público (se redactan IPs antes de enviar)."""
    if provider in ("openai", "mistral", "gemini", "nvidia", "meta", "anthropic", "azure", "ollama_cloud"):
        return True
    return is_cloud_host(normalize_base(provider, api_url))


def model_is_reasoning(model: str) -> bool:
    low = (model or "").lower()
    return any(fam in low for fam in REASONING_FAMILIES)


# --------------------------------------------------------------------------- tokens / ventana


def estimate_tokens(text: str | None) -> int:
    """Estimación 3,6 chars/token + 10 % (texto técnico en español)."""
    return int(math.ceil((len(text or "") / 3.6) * 1.10))


def window_fit(system: str, user: str, max_tokens: int, window: int) -> dict[str, Any]:
    """Ajusta system/user/max_tokens a la ventana del modelo (reserva ~40 % a la salida).

    Devuelve {system, user, max_tokens, clipped, prompt_tokens, window, notice}.
    """
    system = system or ""
    user = user or ""
    max_tokens = max(1, int(max_tokens or 1))
    if not window or int(window) <= 0:
        return {
            "system": system, "user": user, "max_tokens": max_tokens, "clipped": False,
            "prompt_tokens": estimate_tokens(system) + estimate_tokens(user), "window": 0, "notice": "",
        }
    window = int(window)
    budget = max(64, window - 64)
    cap_out = max(256, int(window * 0.40))
    out = min(max_tokens, cap_out)
    sys_tokens = estimate_tokens(system)
    prompt = sys_tokens + estimate_tokens(user)
    clipped = False
    if prompt + out > budget:
        avail_tokens = max(0, budget - out - sys_tokens)
        allowed_chars = max(0, int(avail_tokens * 3.6 / 1.1))
        if len(user) > allowed_chars:
            user = user[:allowed_chars] + "\n\n[contexto recortado para no exceder la ventana del modelo]"
            clipped = True
            prompt = sys_tokens + estimate_tokens(user)
    if prompt + out > budget:
        new_out = max(64, budget - prompt)
        if new_out < out:
            out = new_out
            clipped = True
    notice = f"Ajustado a la ventana del modelo ({window} tokens): salida {out} tokens." if clipped else ""
    return {
        "system": system, "user": user, "max_tokens": int(out), "clipped": clipped,
        "prompt_tokens": prompt, "window": window, "notice": notice,
    }


def known_context_window(model: str) -> int:
    """Ventana conocida aproximada para modelos cloud habituales (0 si no se sabe)."""
    m = (model or "").lower()
    if any(k in m for k in ("gemini", "muse")): return 1_000_000
    if "gpt-4.1" in m: return 1_000_000
    if "claude" in m: return 200_000
    if any(k in m for k in ("o1", "o3", "o4")): return 200_000
    if "gpt-4o" in m or "gpt-4-turbo" in m: return 128_000
    if any(k in m for k in ("mistral", "nvidia", "llama-3.3", "llama-3.1")): return 128_000
    if "qwen" in m or "lfm" in m: return 32_768
    return 0


def context_from_props(data: Any) -> int:
    """Extrae n_ctx de la respuesta de `GET /props` de llama.cpp."""
    if not isinstance(data, dict):
        return 0
    sub = data.get("default_generation_settings")
    if isinstance(sub, dict):
        for key in ("n_ctx", "n_ctx_per_seq"):
            try:
                value = int(sub.get(key) or 0)
                if value > 0:
                    return value
            except (TypeError, ValueError):
                pass
    for key in ("n_ctx", "context_length"):
        try:
            value = int(data.get(key) or 0)
            if value > 0:
                return value
        except (TypeError, ValueError):
            pass
    return 0


# --------------------------------------------------------------------------- razonamiento / JSON


def strip_thinking(content: str | None, reasoning: str | None = None) -> tuple[str, str]:
    """Separa el razonamiento (<think>…</think>, bloques abiertos, reasoning_content) del contenido."""
    text = content or ""
    parts: list[str] = []
    if reasoning:
        parts.append(str(reasoning).strip())
    match = _THINK_RE.search(text)
    if match:
        parts.append(match.group(1).strip())
        text = _THINK_RE.sub("", text)
    opened = re.search(r"<think(?:ing)?>", text, re.I)
    if opened:
        parts.append(text[opened.end():].strip())
        text = text[: opened.start()]
    return text.strip(), "\n\n".join(p for p in parts if p).strip()


_TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")


def _strip_code_fences(text: str) -> str:
    raw = (text or "").strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```[A-Za-z0-9_-]*\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw).strip()
    return raw


def call_json_candidates(text: str) -> list[str]:
    """Devuelve el texto a intentar parsear (original y con comas finales toleradas)."""
    return [text] if _TRAILING_COMMA_RE.search(text) is None else [text, _TRAILING_COMMA_RE.sub(r"\1", text)]


def extract_json_block(text: str) -> Any:
    """Extrae el primer objeto/lista JSON válido (tolera vallas Markdown, texto alrededor,
    candidatos anidados y comas finales). Lanza ValueError si no hay ninguno."""
    raw = _strip_code_fences(text)
    if not raw:
        raise ValueError("la respuesta no contiene un objeto JSON válido")
    # 1) JSON limpio (con o sin comas finales)
    for candidate in call_json_candidates(raw):
        try:
            return json.loads(candidate)
        except ValueError:
            continue
    # 2) Buscar cualquier objeto/lista válido a partir de cada '{' o '['
    decoder = json.JSONDecoder()
    for candidate in call_json_candidates(raw):
        for match in re.finditer(r"[\[{]", candidate):
            try:
                obj, _end = decoder.raw_decode(candidate, match.start())
                return obj
            except ValueError:
                continue
    raise ValueError("la respuesta no contiene un objeto JSON válido")


# --------------------------------------------------------------------------- errores accionables


def is_timeout_or_context_error(exc: BaseException | str) -> bool:
    """True si el error es de tiempo agotado o de fin de contexto (se puede reintentar partiendo)."""
    low = str(exc).lower()
    return any(token in low for token in (
        "timeout", "timed out", "exceed_context_size", "context length", "context size",
        "too long", "n_ctx", "fin de contexto", "maximum context length", "no cabe en la ventana",
    ))


def friendly_http_error(status: int, raw_text: str = "", data: Any = None, provider: str = "") -> str:
    """Traduce un error HTTP a un mensaje accionable (nunca propaga HTML crudo)."""
    raw = raw_text or ""
    msg = ""
    err_type = ""
    err_code = ""
    if isinstance(data, dict):
        err = data.get("error")
        if isinstance(err, dict):
            msg = str(err.get("message") or data.get("message") or "")
            err_type = str(err.get("type") or "")
            err_code = str(err.get("code") or "")
        elif isinstance(err, str):
            msg = err
        elif data.get("message"):
            msg = str(data["message"])
    if not msg:
        stripped = raw.lstrip()
        if stripped[:15].lower().startswith(("<!doctype", "<html", "<head")):
            title = re.search(r"<title>(.*?)</title>", raw, re.I | re.S)
            msg = f"el proxy devolvió una página HTML ({(title.group(1).strip() if title else 'sin título')[:80]})"
        else:
            msg = re.sub(r"\s+", " ", raw).strip()[:300]
    low = (msg + " " + err_type + " " + str(err_code) + " " + raw[:500]).lower()
    if any(k in low for k in ("exceed_context_size", "context length", "context size", "too long", "n_ctx")):
        extra = ""
        if isinstance(data, dict):
            err_obj = data.get("error") if isinstance(data.get("error"), dict) else {}
            nums = {}
            for key in ("n_prompt_tokens", "n_ctx", "n_predict"):
                value = data.get(key, err_obj.get(key))
                if value is not None:
                    nums[key] = value
            if nums:
                extra = " [" + ", ".join(f"{k}={v}" for k, v in nums.items()) + "]"
        return f"Fin de contexto: el prompt no cabe en el modelo{extra} ({msg}). Sube la ventana del servidor o reduce el contexto."
    if "model not found" in low or "invalid model" in low or ("not found" in low and "model" in low):
        return f"El modelo no existe en el proveedor ({msg}). Usa «Listar modelos» para elegir el id exacto."
    if status == 503 or "loading model" in low:
        return f"Servidor de IA ocupado (503): el modelo se está cargando; espera 15-30 s ({msg})."
    if status in (502, 504):
        return f"El servidor de IA no respondió ({status}): {msg}."
    if status == 404:
        return f"404: Base URL o ruta incorrectas (la Base URL es la raíz del servidor, sin /chat/completions): {msg}."
    if status in (401, 403):
        return f"API key inválida o sin permisos ({status}): {msg}."
    if status == 429:
        return f"Límite de peticiones o cuota agotada (429): {msg}."
    if "degraded function cannot be invoked" in low:
        return f"El modelo está degradado temporalmente en el proveedor: {msg}."
    return f"LLM API Error ({status}): {msg}"


# --------------------------------------------------------------------------- modelos


def parse_models_payload(data: Any) -> list[dict[str, Any]]:
    """Normaliza respuestas de /v1/models, /models, /api/tags o /v1beta/openai/models."""
    out: list[dict[str, Any]] = []
    if not isinstance(data, dict):
        return out
    items: list[Any] = []
    if isinstance(data.get("data"), list):
        items = data["data"]
    elif isinstance(data.get("models"), list):
        items = data["models"]
    for item in items:
        if isinstance(item, str):
            out.append({"id": item, "context": 0})
            continue
        if not isinstance(item, dict):
            continue
        mid = item.get("id") or item.get("name") or item.get("model")
        if not mid:
            continue
        ctx = item.get("context_length") or item.get("context_window") or item.get("max_model_len") or item.get("inputTokenLimit") or item.get("context") or 0
        try:
            ctx = int(ctx or 0)
        except (TypeError, ValueError):
            ctx = 0
        out.append({"id": str(mid), "context": ctx})
    return out


def pick_suggested_model(models: list[dict[str, Any]]) -> str:
    """Primer modelo de chat razonable (salta embeddings, TTS, moderación, imagen...)."""
    skip = ("embed", "tts", "whisper", "dall-e", "moderation", "rerank", "image", "audio", "bge-", "e5-")
    for item in models:
        mid = str(item.get("id") or "")
        if mid and not any(token in mid.lower() for token in skip):
            return mid
    return str(models[0].get("id") or "") if models else ""
