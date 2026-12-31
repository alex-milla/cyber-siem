"""Cliente IA multi-proveedor (OpenAI-compatible, Anthropic, Azure, Ollama nativo/Muse...).

Reglas portadas de `md/llm-api.md`:
  * `stream: false` explícito, `max_tokens` efectivo, Base URL normalizada.
  * Un reintento ante 502/503/504 (modelo cargando) con espera configurable.
  * Payload adaptable ante 400/422 (sin `response_format`/`temperature`/plantilla,
    `max_completion_tokens`, `system` unido al `user`).
  * Razonamiento: `chat_template_kwargs.enable_thinking=false` + `/no_think`
    solo en locales no-cloud; limpieza de `<think>`/`reasoning_content`;
    reintento con más presupuesto si la salida queda vacía por razonamiento.
  * Errores traducidos a mensajes accionables.

`AiProvider.chat()` mantiene la firma histórica (system, user, model, temperature,
json_mode) y lee `think`, `max_tokens`, `provider`, `api_key`, `timeout`,
`retry_delay` de `cfg`.
"""
from __future__ import annotations

import logging
import os
import time
from typing import Any

import httpx

from ai.transport import (
    DEFAULT_MODELS,
    _VERSIONED_RE,
    anthropic_endpoint,
    azure_endpoint,
    context_from_props,
    friendly_http_error,
    is_cloud_host,
    known_context_window,
    model_is_reasoning,
    model_list_endpoints,
    normalize_base,
    ollama_native_base,
    openai_chat_endpoints,
    parse_models_payload,
    pick_suggested_model,
    strip_thinking,
)

logger = logging.getLogger("siem.ai")

DEFAULT_TIMEOUT = 300.0
DEFAULT_MAX_TOKENS = 2048
DEFAULT_RETRY_DELAY = 20.0


class ProviderError(RuntimeError):
    """Error de comunicación o de formato con un proveedor IA."""


def _is_model_not_found_error(exc: BaseException) -> bool:
    low = str(exc).lower()
    return any(tok in low for tok in (
        "model not found", "invalid model", "model_not_found", "unknown model",
        "does not exist", "no existe en el proveedor",
    ))


def _env_key(env_name: str) -> str:
    raw = os.environ.get(env_name or "", "") if env_name else ""
    return "" if raw.strip() in ("", "change_me") else raw.strip()


def _timeout_obj(total: float) -> httpx.Timeout:
    total = max(1.0, float(total))
    return httpx.Timeout(total, connect=min(10.0, total))


class AiProvider:
    def __init__(self, name: str, cfg: dict[str, Any], *, http_client: Any = None) -> None:
        self.name = name
        self.provider = str(cfg.get("provider") or "custom")
        self.base_url = str(cfg.get("base_url") or cfg.get("api_url") or "").rstrip("/")
        self.api_key_env = str(cfg.get("api_key_env") or "")
        if cfg.get("api_key") is not None:
            self.api_key = str(cfg.get("api_key") or "").strip()
        else:
            self.api_key = _env_key(self.api_key_env)
        self.privacy = str(cfg.get("privacy") or ("public" if self.provider not in ("custom", "ollama") else "local"))
        self.redact = bool(cfg.get("redact", self.privacy == "public"))
        self.timeout = float(cfg.get("timeout") or DEFAULT_TIMEOUT)
        self.think = bool(cfg.get("think", True))
        self.max_tokens = int(cfg.get("max_tokens") or DEFAULT_MAX_TOKENS)
        self.model = str(cfg.get("model") or "")
        self.server_tools = [str(x).strip() for x in (cfg.get("server_tools") or []) if str(x).strip()]
        self.allow_length_empty = bool(cfg.get("allow_length_empty", False))
        if cfg.get("retry_delay") is not None:
            self.retry_delay = float(cfg["retry_delay"])
        else:
            try:
                self.retry_delay = max(0.0, float(os.environ.get("LLM_503_RETRY_DELAY", DEFAULT_RETRY_DELAY)))
            except ValueError:
                self.retry_delay = DEFAULT_RETRY_DELAY
        self.sleep = cfg.get("sleep_fn") or time.sleep
        self.http = http_client  # inyectable en tests (httpx.Client con MockTransport)

    # -- utilidades ---------------------------------------------------------

    def _headers(self, kind: str = "openai") -> dict[str, str]:
        headers = {"Content-Type": "application/json", "User-Agent": "siem-lxc-ai"}
        if kind == "anthropic":
            headers["anthropic-version"] = "2023-06-01"
            if self.api_key:
                headers["x-api-key"] = self.api_key
        elif kind == "azure":
            if self.api_key:
                headers["api-key"] = self.api_key
        elif self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def _post(self, url: str, body: dict[str, Any], headers: dict[str, str]) -> httpx.Response:
        timeout = _timeout_obj(self.timeout)
        try:
            if self.http is not None:
                return self.http.post(url, json=body, headers=headers, timeout=timeout)
            return httpx.post(url, json=body, headers=headers, timeout=timeout)
        except httpx.TimeoutException as exc:
            raise ProviderError(
                f"El modelo en {self.name} superó el timeout de {self.timeout:.0f} s "
                f"({type(exc).__name__}). Reduce max_tokens o el tamaño de trozo/contexto "
                "(max_input_tokens), desactiva «think» en la tarea o usa un modelo más ligero."
            ) from exc
        except httpx.HTTPError as exc:
            raise ProviderError(f"HTTP error de red con {self.name}: {type(exc).__name__}: {exc}") from exc

    def _post_with_retry(self, url: str, body: dict[str, Any], headers: dict[str, str]) -> httpx.Response:
        resp = self._post(url, body, headers)
        if resp.status_code in (502, 503, 504) and self.retry_delay >= 0:
            logger.info("proveedor %s: %s; reintento en %.0f s", self.name, resp.status_code, self.retry_delay)
            try:
                self.sleep(self.retry_delay)
            except Exception:  # pragma: no cover
                pass
            resp = self._post(url, body, headers)
        return resp

    def _raise_http(self, resp: httpx.Response) -> None:
        try:
            data = resp.json()
        except ValueError:
            data = None
        friendly = friendly_http_error(resp.status_code, resp.text or "", data, self.name)
        raise ProviderError(f"HTTP {resp.status_code} de {self.name}: {friendly}")

    def _local_template_allowed(self) -> bool:
        """Solo locales no-cloud (llama.cpp/LM Studio/vLLM/Unsloth/Ollama) admiten plantilla."""
        if self.provider not in ("custom", "ollama"):
            return False
        base = self.base_url or normalize_base(self.provider, self.base_url)
        return bool(base) and not is_cloud_host(base)

    # -- construcción de cuerpo / transporte por familia --------------------

    def _base_messages(self, system: str, user: str) -> list[dict[str, str]]:
        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": user})
        return messages

    def _openai_body(self, system: str, user: str, model: str, temperature: float, json_mode: bool,
                     max_tokens: int, think: bool, meta: bool = False) -> dict[str, Any]:
        local = self._local_template_allowed()
        system_text = system
        if not think and local and model_is_reasoning(model):
            system_text = (system + " /no_think").strip()
        messages = self._base_messages(system_text, user)
        if meta:
            body: dict[str, Any] = {
                "model": model, "messages": messages,
                "max_completion_tokens": int(max_tokens), "stream": False,
            }
            if not think:
                body["reasoning_effort"] = "low"
            return body
        body = {
            "model": model,
            "messages": messages,
            "temperature": float(temperature),
            "max_tokens": int(max_tokens),
            "stream": False,
        }
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        if not think and local:
            body["chat_template_kwargs"] = {"enable_thinking": False}
        if self.server_tools and local:
            # Herramientas de servidor de Unsloth Desktop (p. ej. web_search).
            body["enable_tools"] = True
            body["enabled_tools"] = list(self.server_tools)
            body["permission_mode"] = "off"
        return body

    @staticmethod
    def _adapt_openai_body(body: dict[str, Any]) -> dict[str, Any]:
        """Reintento para modelos estrictos: sin response_format/temperature/plantilla,
        `max_completion_tokens`, y `system` unido al primer `user`."""
        adapted = dict(body)
        adapted.pop("response_format", None)
        adapted.pop("temperature", None)
        adapted.pop("chat_template_kwargs", None)
        # Las herramientas de servidor se conservan en el reintento adaptable: si el
        # servidor no las soporta, el eslabón falla y cae al siguiente de la cadena.
        if "max_tokens" in adapted:
            adapted["max_completion_tokens"] = adapted.pop("max_tokens")
        messages = [dict(m) for m in adapted.get("messages") or []]
        system_parts = [m.get("content", "") for m in messages if m.get("role") == "system"]
        rest = [m for m in messages if m.get("role") != "system"]
        if system_parts and rest and rest[0].get("role") == "user":
            rest[0]["content"] = "\n\n".join(system_parts + [str(rest[0].get("content", ""))])
        elif system_parts:
            rest.insert(0, {"role": "user", "content": "\n\n".join(system_parts)})
        adapted["messages"] = rest
        return adapted

    @staticmethod
    def _parse_openai(resp: httpx.Response, name: str) -> tuple[str, str, str]:
        try:
            data = resp.json()
            choice = data["choices"][0]
            message = choice["message"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise ProviderError(f"respuesta inesperada de {name}: sin choices[0].message.content") from exc
        content = message.get("content")
        if isinstance(content, list):
            parts = []
            for block in content:
                if isinstance(block, dict) and block.get("type") in ("text", "output_text") and block.get("text"):
                    parts.append(str(block["text"]))
                elif isinstance(block, str):
                    parts.append(block)
            content = "\n".join(parts)
        elif content is None:
            content = ""
        reasoning = message.get("reasoning_content") or message.get("reasoning") or ""
        finish = str(choice.get("finish_reason") or "")
        return str(content), str(reasoning or ""), finish

    def _chat_openai(self, system: str, user: str, model: str, temperature: float, json_mode: bool,
                     max_tokens: int, think: bool) -> tuple[str, str, str]:
        meta = self.provider == "meta"
        body = self._openai_body(system, user, model, temperature, json_mode, max_tokens, think, meta=meta)
        if self.provider == "azure":
            endpoints = [azure_endpoint(self.base_url, model)]
            headers = self._headers("azure")
        else:
            endpoints = openai_chat_endpoints(self.provider, self.base_url)
            headers = self._headers("openai")
        if not endpoints:
            raise ProviderError(f"proveedor {self.name}: falta Base URL")
        last_error: ProviderError | None = None
        for idx, url in enumerate(endpoints):
            resp = self._post_with_retry(url, body, headers)
            if resp.status_code == 404 and idx < len(endpoints) - 1:
                last_error = ProviderError(f"HTTP 404 de {self.name}: {friendly_http_error(404, resp.text, None, self.name)}")
                continue
            if resp.status_code in (400, 422) and not meta:
                try:
                    adapted = self._adapt_openai_body(body)
                except Exception:  # pragma: no cover
                    adapted = None
                if adapted is not None and adapted != body:
                    body = adapted
                    resp = self._post(url, body, headers) if self.retry_delay >= 0 else resp
            if resp.status_code >= 400:
                self._raise_http(resp)
            return self._parse_openai(resp, self.name)
        raise last_error or ProviderError(f"HTTP 404 de {self.name}")

    def _chat_anthropic(self, system: str, user: str, model: str, temperature: float, json_mode: bool,
                        max_tokens: int) -> tuple[str, str, str]:
        url = anthropic_endpoint(self.base_url)
        body: dict[str, Any] = {
            "model": model, "max_tokens": int(max_tokens),
            "messages": [{"role": "user", "content": user}],
        }
        if system:
            body["system"] = system
        if temperature is not None:
            body["temperature"] = float(temperature)
        resp = self._post_with_retry(url, body, self._headers("anthropic"))
        if resp.status_code >= 400:
            self._raise_http(resp)
        try:
            data = resp.json()
        except ValueError as exc:
            raise ProviderError(f"respuesta inesperada de {self.name}: no JSON") from exc
        blocks = data.get("content") if isinstance(data, dict) else None
        if not isinstance(blocks, list):
            raise ProviderError(f"respuesta inesperada de {self.name}: sin content")
        texts: list[str] = []
        thinking: list[str] = []
        for block in blocks:
            if not isinstance(block, dict):
                continue
            btype = block.get("type")
            if btype == "text":
                texts.append(str(block.get("text") or ""))
            elif btype in ("thinking", "redacted_thinking"):
                if block.get("thinking"):
                    thinking.append(str(block["thinking"]))
        finish = "length" if str(data.get("stop_reason") or "") == "max_tokens" else str(data.get("stop_reason") or "")
        return "\n".join(texts), "\n".join(thinking), finish

    def _chat_ollama_native(self, system: str, user: str, model: str, json_mode: bool,
                            max_tokens: int, think: bool) -> tuple[str, str, str]:
        if not self.base_url:
            base = "https://ollama.com" if self.provider == "ollama_cloud" else "http://localhost:11434"
        else:
            base = ollama_native_base(self.base_url)
        url = base + "/api/chat"
        system_text = system
        if not think and model_is_reasoning(model):
            system_text = (system + " /no_think").strip()
        body: dict[str, Any] = {
            "model": model,
            "messages": self._base_messages(system_text, user),
            "stream": False,
            "options": {"num_predict": int(max_tokens)},
            "think": bool(think),
        }
        if json_mode:
            body["format"] = "json"
        resp = self._post_with_retry(url, body, self._headers("openai"))
        if resp.status_code == 404:
            raise _NotFoundOllama("404 nativo")
        if resp.status_code >= 400:
            self._raise_http(resp)
        try:
            data = resp.json()
        except ValueError as exc:
            raise ProviderError(f"respuesta inesperada de {self.name}: no JSON") from exc
        if isinstance(data, dict) and data.get("error"):
            raise ProviderError(f"HTTP 500 de {self.name}: {data.get('error')}")
        message = data.get("message") if isinstance(data, dict) else None
        if not isinstance(message, dict):
            raise ProviderError(f"respuesta inesperada de {self.name}: sin message")
        finish = "length" if str(data.get("done_reason") or "") == "length" else ""
        return str(message.get("content") or ""), str(message.get("thinking") or ""), finish

    def _dispatch(self, system: str, user: str, model: str, temperature: float, json_mode: bool,
                  max_tokens: int, think: bool) -> tuple[str, str, str]:
        if self.provider == "anthropic":
            return self._chat_anthropic(system, user, model, temperature, json_mode, max_tokens)
        if self.provider in ("ollama", "ollama_cloud"):
            try:
                return self._chat_ollama_native(system, user, model, json_mode, max_tokens, think)
            except _NotFoundOllama:
                # llama.cpp no tiene API nativa: probar transporte OpenAI
                base = ollama_native_base(self.base_url)
                saved = self.base_url
                try:
                    self.base_url = base + "/v1"
                    prev_provider = self.provider
                    self.provider = "ollama"
                    try:
                        return self._chat_openai(system, user, model, temperature, json_mode, max_tokens, think)
                    finally:
                        self.provider = prev_provider
                finally:
                    self.base_url = saved
        return self._chat_openai(system, user, model, temperature, json_mode, max_tokens, think)

    def _resolve_real_model(self, exc: Exception, model: str) -> str:
        """Ante «model not found», consulta la lista de modelos y devuelve el sugerido."""
        if not _is_model_not_found_error(exc):
            return ""
        try:
            cfg = {
                "provider": self.provider,
                "api_url": self.base_url,
                "model": self.model or model,
                "api_key": self.api_key,
                "api_key_env": self.api_key_env,
            }
            listed = list_provider_models(
                cfg, http_client=self.http, timeout=min(15.0, max(5.0, self.timeout)),
            )
            suggested = str(listed.get("suggested") or "")
        except Exception as exc2:  # noqa: BLE001 - la resolución nunca oculta el error original
            logger.info("proveedor %s: no se pudo resolver el modelo real: %s", self.name, exc2)
            return ""
        return "" if not suggested or suggested == model else suggested

    # -- API pública --------------------------------------------------------

    def chat(
        self,
        system: str,
        user: str,
        model: str,
        temperature: float,
        json_mode: bool = True,
    ) -> str:
        """Envía la conversación y devuelve el texto limpio (sin razonamiento)."""
        model = model or self.model or DEFAULT_MODELS.get(self.provider, "")
        try:
            content, reasoning, finish = self._dispatch(
                system, user, model, temperature, json_mode, self.max_tokens, self.think
            )
        except ProviderError as exc:
            resolved = self._resolve_real_model(exc, model)
            if not resolved:
                raise
            logger.info("proveedor %s: el modelo %r no existe; reintento con %r", self.name, model, resolved)
            model = resolved
            content, reasoning, finish = self._dispatch(
                system, user, model, temperature, json_mode, self.max_tokens, self.think
            )
        clean, thinking = strip_thinking(content, reasoning)
        if not clean.strip() and (thinking or finish == "length") and not self.allow_length_empty:
            # Reintento único sin razonamiento y con más presupuesto de salida
            bigger = min(8192, max(self.max_tokens * 2, 4096))
            logger.info("proveedor %s: salida vacía con razonamiento/longitud; reintento sin think (%d tokens)", self.name, bigger)
            content, reasoning, finish = self._dispatch(system, user, model, temperature, json_mode, bigger, False)
            clean, thinking = strip_thinking(content, reasoning)
        if not clean.strip():
            if self.allow_length_empty and finish == "length":
                return clean
            if thinking:
                raise ProviderError(
                    f"El modelo agotó la salida razonando en {self.name} ({self.max_tokens} tokens); sube max_tokens o desactiva think"
                )
            raise ProviderError(f"respuesta vacía de {self.name}")
        return clean


class _NotFoundOllama(ProviderError):
    """404 en la API nativa de Ollama: se intenta el transporte OpenAI."""


# --------------------------------------------------------------------------- modelos / pruebas


def _get_json(url: str, headers: dict[str, str], timeout: float, http_client: Any = None) -> httpx.Response:
    t = _timeout_obj(timeout)
    try:
        if http_client is not None:
            return http_client.get(url, headers=headers, timeout=t)
        return httpx.get(url, headers=headers, timeout=t)
    except httpx.HTTPError as exc:
        raise ProviderError(f"error de red: {type(exc).__name__}: {exc}") from exc


def list_provider_models(
    cfg: dict[str, Any], *, http_client: Any = None, timeout: float = 15.0
) -> dict[str, Any]:
    """Lista modelos del proveedor probando sus endpoints de modelos conocidos."""
    provider = str(cfg.get("provider") or "custom")
    api_url = str(cfg.get("api_url") or cfg.get("base_url") or "")
    api_key = cfg.get("api_key")
    key = str(api_key).strip() if api_key is not None else _env_key(str(cfg.get("api_key_env") or ""))
    endpoints = model_list_endpoints(provider, api_url)
    if not endpoints:
        raise ProviderError("Azure OpenAI no publica listado de modelos: escribe el nombre del deployment a mano")
    headers = {"User-Agent": "siem-lxc-ai"}
    if provider == "anthropic":
        headers["anthropic-version"] = "2023-06-01"
        if key:
            headers["x-api-key"] = key
    elif key:
        headers["Authorization"] = f"Bearer {key}"
    last = ""
    for url in endpoints:
        resp = _get_json(url, headers, timeout, http_client)
        if resp.status_code in (401, 403, 429) or resp.status_code >= 500:
            try:
                data = resp.json()
            except ValueError:
                data = None
            raise ProviderError(f"HTTP {resp.status_code}: {friendly_http_error(resp.status_code, resp.text, data, provider)}")
        if resp.status_code == 404:
            last = url
            continue
        if resp.status_code >= 400:
            last = url
            continue
        try:
            data = resp.json()
        except ValueError:
            last = url
            continue
        models = parse_models_payload(data)
        if models:
            for m in models:
                m["id"] = _clean_ollama_model_id(m["id"])
            suggested = pick_suggested_model(models)
            chosen = next((m for m in models if m["id"] == suggested), None)
            ctx = int((chosen or {}).get("context") or 0) or known_context_window(suggested)
            if ctx == 0:
                ctx = max((int(m.get("context") or 0) for m in models), default=0)
            return {"models": models, "suggested": suggested, "context": int(ctx or 0), "endpoint": url}
        last = url
    raise ProviderError(f"No se pudo listar modelos (probado: {', '.join(endpoints)}). Última prueba: {last}")


def _clean_ollama_model_id(model_id: str) -> str:
    # Ollama /api/tags devuelve "model": "name" y "name": "name:latest"; se prefiere tal cual
    return str(model_id)


def probe_provider(cfg: dict[str, Any], *, http_client: Any = None) -> dict[str, Any]:
    """Ping corto (16 tokens, 20 s) para validar URL, clave y modelo."""
    provider = str(cfg.get("provider") or "custom")
    model = str(cfg.get("model") or "") or DEFAULT_MODELS.get(provider, "")
    if not model:
        raise ProviderError("Indica el modelo antes de probar la conexión")
    cfg2 = dict(cfg)
    cfg2.update({
        "think": False, "max_tokens": 16, "timeout": min(20.0, float(cfg.get("timeout") or 20.0)),
        "retry_delay": 0, "allow_length_empty": True,
    })
    t0 = time.monotonic()
    try:
        provider_obj = AiProvider("probe", cfg2, http_client=http_client)
        provider_obj.chat("Eres un asistente. Responde en español.", "ping", model, 0.0, json_mode=False)
    except ProviderError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise ProviderError(f"{type(exc).__name__}: {exc}") from exc
    ms = int((time.monotonic() - t0) * 1000)
    return {"ok": True, "model": model, "ms": ms, "detail": f"Conexión correcta con {model} ({ms} ms)"}


def detect_provider_context(cfg: dict[str, Any], *, http_client: Any = None, timeout: float = 4.0) -> int:
    """Ventana del modelo: declarada, `GET /props` en llama.cpp local o ventana conocida."""
    declared = int(cfg.get("context_tokens") or 0)
    if declared > 0:
        return declared
    provider = str(cfg.get("provider") or "custom")
    base = str(cfg.get("api_url") or cfg.get("base_url") or "")
    model = str(cfg.get("model") or "")
    if provider in ("custom", "ollama") and base and not is_cloud_host(normalize_base(provider, base)):
        roots: list[str] = []
        if provider == "ollama":
            roots.append(ollama_native_base(base))
        else:
            b = normalize_base(provider, base)
            if b.lower().endswith("/chat/completions"):
                b = b[: -len("/chat/completions")]
            elif _VERSIONED_RE.sub("", b) != b:
                b = _VERSIONED_RE.sub("", b)
            roots.append(b)
        for root in dict.fromkeys(r for r in roots if r):
            try:
                resp = _get_json(root.rstrip("/") + "/props", {"User-Agent": "siem-lxc-ai"}, timeout, http_client)
                if resp.status_code == 200:
                    ctx = context_from_props(resp.json())
                    if ctx > 0:
                        return ctx
            except Exception:  # noqa: BLE001
                continue
    return known_context_window(model)
