"""Tests del motor IA v2: cifrado de claves, transporte por proveedor, ventana/pipeline y registro en BD."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import create_engine
from sqlmodel import Session, SQLModel, select

from ai import registry
from ai.client import (
    AiProvider,
    ProviderError,
    detect_provider_context,
    list_provider_models,
    probe_provider,
)
from ai.crypto import KeyCryptoError, decrypt_secret, encrypt_secret
from ai.schemas import CampaignAnalysis, FrameworkMatch
from ai.transport import (
    anthropic_endpoint,
    azure_endpoint,
    context_from_props,
    estimate_tokens,
    extract_json_block,
    friendly_http_error,
    known_context_window,
    model_list_endpoints,
    ollama_native_base,
    openai_chat_endpoints,
    parse_models_payload,
    pick_suggested_model,
    strip_thinking,
    window_fit,
)
from app.models import Campaign, LlmCallLog, LlmLock, LlmProfile, LlmTaskConfig, Tenant, Zone


def mock_client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def json_response(content: str, *, finish_reason: str | None = None, reasoning: str | None = None, status: int = 200):
    message: dict = {"content": content}
    if reasoning is not None:
        message["reasoning_content"] = reasoning
    return httpx.Response(status, json={"choices": [{"message": message, "finish_reason": finish_reason}]})


# --------------------------------------------------------------------------- crypto


def test_cifrado_claves_roundtrip_y_errores(monkeypatch):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-maestra-de-pruebas-123456")
    tok1 = encrypt_secret("sk-secreto-123")
    tok2 = encrypt_secret("sk-secreto-123")
    assert tok1 != tok2 and "sk-secreto-123" not in tok1  # nonce aleatorio, sin texto en claro
    assert decrypt_secret(tok1) == "sk-secreto-123" and decrypt_secret(tok2) == "sk-secreto-123"
    assert encrypt_secret("") == "" and decrypt_secret("") == ""
    with pytest.raises(KeyCryptoError):
        decrypt_secret(tok1[:-4] + "AAAA")  # manipulado
    with pytest.raises(KeyCryptoError):
        decrypt_secret(tok1, secret="otra-clave-maestra-distinta-00")  # cambió la maestra
    monkeypatch.delenv("APP_SECRET_KEY", raising=False)
    with pytest.raises(KeyCryptoError, match="APP_SECRET_KEY"):
        encrypt_secret("x")
    with pytest.raises(KeyCryptoError):
        decrypt_secret(tok1)


# --------------------------------------------------------------------------- transporte puro


def test_normalizacion_urls_y_endpoints():
    assert openai_chat_endpoints("custom", "http://h:8080") == [
        "http://h:8080/v1/chat/completions", "http://h:8080/chat/completions"]
    assert openai_chat_endpoints("custom", "http://h:8080/v1") == ["http://h:8080/v1/chat/completions"]
    assert openai_chat_endpoints("custom", "http://h:8080/v1/chat/completions") == ["http://h:8080/v1/chat/completions"]
    assert openai_chat_endpoints("custom", "http://h:8080/v1/") == ["http://h:8080/v1/chat/completions"]
    assert openai_chat_endpoints("openai", "") == ["https://api.openai.com/v1/chat/completions"]
    assert openai_chat_endpoints("mistral", "https://api.mistral.ai") == ["https://api.mistral.ai/v1/chat/completions"]
    assert openai_chat_endpoints("gemini", "https://generativelanguage.googleapis.com") == [
        "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"]
    assert openai_chat_endpoints("nvidia", "") == ["https://integrate.api.nvidia.com/v1/chat/completions"]
    assert openai_chat_endpoints("meta", "") == ["https://api.meta.ai/v1/chat/completions"]
    assert anthropic_endpoint("") == "https://api.anthropic.com/v1/messages"
    assert anthropic_endpoint("https://api.anthropic.com/v1") == "https://api.anthropic.com/v1/messages"
    assert anthropic_endpoint("https://api.anthropic.com/v1/messages") == "https://api.anthropic.com/v1/messages"
    assert azure_endpoint("https://r.openai.azure.com/", "dep1") == (
        "https://r.openai.azure.com/openai/deployments/dep1/chat/completions?api-version=2024-02-15-preview")
    assert ollama_native_base("http://h:11434/api/chat") == "http://h:11434"
    assert ollama_native_base("http://h:11434/v1") == "http://h:11434"
    assert ollama_native_base("") == "http://localhost:11434"
    assert model_list_endpoints("openai", "") == ["https://api.openai.com/v1/models"]
    assert model_list_endpoints("custom", "http://h:8080") == ["http://h:8080/v1/models", "http://h:8080/models"]
    assert model_list_endpoints("ollama", "http://h:11434")[0] == "http://h:11434/api/tags"
    assert model_list_endpoints("anthropic", "") == ["https://api.anthropic.com/v1/models"]
    assert model_list_endpoints("azure", "https://r") == []


def test_estimacion_tokens_y_window_fit():
    assert estimate_tokens("a" * 36) == 11  # 10 tokens + 10 %
    assert estimate_tokens("") == 0
    fit = window_fit("sys", "u" * 100, 800, 0)
    assert fit["clipped"] is False and fit["max_tokens"] == 800 and fit["user"] == "u" * 100 and fit["window"] == 0

    # Ventana pequeña: recorta el user y limita la salida al 40 %
    big_user = "x" * 20000
    fit = window_fit("sys", big_user, 2048, 1000)
    assert fit["clipped"] is True and fit["max_tokens"] <= 400
    assert len(fit["user"]) < len(big_user) and "[contexto recortado" in fit["user"]
    assert "Ajustado a la ventana del modelo (1000 tokens)" in fit["notice"]
    assert fit["prompt_tokens"] + fit["max_tokens"] <= 1000

    # Sistema enorme: la salida baja hasta el hueco disponible (mínimo 64)
    fit2 = window_fit("s" * 5000, "user", 2048, 512)
    assert fit2["max_tokens"] <= 256 and fit2["clipped"] is True


def test_strip_thinking_y_extract_json():
    assert strip_thinking("Hola <think>pienso</think> mundo", None) == ("Hola  mundo", "pienso")
    assert strip_thinking("", "razonamiento interno") == ("", "razonamiento interno")
    assert strip_thinking("<thinking>abierto sin cerrar", None) == ("", "abierto sin cerrar")
    assert strip_thinking("  respuesta  ", None) == ("respuesta", "")

    assert extract_json_block("```json\n{\"a\": 1}\n```") == {"a": 1}
    assert extract_json_block('Aquí: {"a": "x}y", "b": {"c": [1, 2]}} fin') == {"a": "x}y", "b": {"c": [1, 2]}}
    assert extract_json_block("```\n[1, 2, 3]\n```") == [1, 2, 3]
    for bad in ("sin json", "{roto"):
        with pytest.raises(ValueError):
            extract_json_block(bad)


def test_errores_http_accionables():
    e = friendly_http_error(400, "", {"error": {"message": "exceeds the available context size", "type": "exceed_context_size_error"},
                                       "n_prompt_tokens": 2100, "n_ctx": 1536})
    assert "Fin de contexto" in e and "n_prompt_tokens=2100" in e and "n_ctx=1536" in e
    assert "no existe" in friendly_http_error(404, "", {"error": {"message": "Model not found"}})
    assert "ocupado (503)" in friendly_http_error(503, "", {"error": {"message": "loading model"}})
    assert "página HTML (502 Bad Gateway)" in friendly_http_error(502, "<html><head><title>502 Bad Gateway</title></head></html>")
    assert "Base URL" in friendly_http_error(404, "404 page not found")
    assert "API key" in friendly_http_error(401, "", {"error": {"message": "unauthorized: Invalid API Key"}})
    assert "cuota" in friendly_http_error(429, "", {"error": {"message": "rate limit"}})
    assert "degradado" in friendly_http_error(500, "", {"error": {"message": "DEGRADED function cannot be invoked"}})
    assert friendly_http_error(418, "teapot").startswith("LLM API Error (418)")


def test_modelos_y_ventanas_conocidas():
    parsed = parse_models_payload({"data": [
        {"id": "text-embedding-3-small"},
        {"id": "chat-model", "context_length": 8192},
        "bare-model",
    ]})
    assert parsed == [{"id": "text-embedding-3-small", "context": 0}, {"id": "chat-model", "context": 8192},
                      {"id": "bare-model", "context": 0}]
    assert pick_suggested_model(parsed) == "chat-model"
    assert parse_models_payload({"models": [{"name": "llama3.1:latest", "model": "llama3.1"}]})[0]["id"] in ("llama3.1:latest", "llama3.1")
    assert known_context_window("claude-3-5-sonnet") == 200_000
    assert known_context_window("mistral-large-latest") == 128_000
    assert known_context_window("modelo-desconocido") == 0
    assert context_from_props({"default_generation_settings": {"n_ctx": 1536}}) == 1536
    assert context_from_props({"n_ctx": 4096}) == 4096 and context_from_props({}) == 0


# --------------------------------------------------------------------------- cliente por proveedor


def test_openai_custom_fallback_404_y_cuerpo_chat_template():
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append({"url": str(request.url), "body": body, "auth": request.headers.get("authorization")})
        if request.url.path == "/v1/chat/completions":
            return httpx.Response(404, text="not found")
        return json_response("hola")

    provider = AiProvider("loc", {"provider": "custom", "base_url": "http://h:8080", "model": "qwen3-32b",
                                  "think": False, "max_tokens": 512, "api_key": ""}, http_client=mock_client(handler))
    out = provider.chat("sys", "user", "qwen3-32b", 0.1, json_mode=True)
    assert out == "hola"
    assert [s["url"] for s in seen] == ["http://h:8080/v1/chat/completions", "http://h:8080/chat/completions"]
    body = seen[1]["body"]
    assert body["stream"] is False and body["max_tokens"] == 512 and body["model"] == "qwen3-32b"
    assert body["response_format"] == {"type": "json_object"}
    # Local + modelo de razonamiento + think=False -> plantilla y /no_think
    assert body["chat_template_kwargs"] == {"enable_thinking": False}
    assert body["messages"][0]["content"].endswith("/no_think")
    assert seen[1]["auth"] is None


def test_openai_cloud_no_manda_plantilla_y_think_true_no_toca_nada():
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return json_response("ok")

    provider = AiProvider("pub", {"provider": "openai", "base_url": "", "api_key": "sk-x", "think": False,
                                  "max_tokens": 100}, http_client=mock_client(handler))
    assert provider.chat("sys", "user", "qwen3-32b", 0.2, json_mode=False) == "ok"
    body = seen[0]
    assert "chat_template_kwargs" not in body and "response_format" not in body
    assert body["messages"][0] == {"role": "system", "content": "sys"} and body["stream"] is False

    seen.clear()
    local = AiProvider("loc", {"provider": "custom", "base_url": "http://h/v1", "think": True}, http_client=mock_client(handler))
    assert local.chat("sys", "user", "qwen3-32b", 0.2, json_mode=False) == "ok"
    body = seen[0]
    assert "chat_template_kwargs" not in body and body["messages"][0]["content"] == "sys"
    assert body["max_tokens"] == 2048  # default


def test_reintento_503_con_espera():
    calls: list[int] = []
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(503, json={"error": {"message": "loading model"}})
        return json_response("recuperado")

    provider = AiProvider("loc", {"provider": "custom", "base_url": "http://h/v1", "retry_delay": 7, "sleep_fn": sleeps.append},
                          http_client=mock_client(handler))
    assert provider.chat("s", "u", "m", 0.1) == "recuperado"
    assert len(calls) == 2 and sleeps == [7]

    # Si el segundo también es 503 -> error traducido
    calls.clear()

    def always_503(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(503, json={"error": {"message": "loading model"}})

    provider2 = AiProvider("loc", {"provider": "custom", "base_url": "http://h/v1", "retry_delay": 0, "sleep_fn": sleeps.append},
                           http_client=mock_client(always_503))
    with pytest.raises(ProviderError, match="HTTP 503") as excinfo:
        provider2.chat("s", "u", "m", 0.1)
    assert "ocupado (503)" in str(excinfo.value) and len(calls) == 2


def test_adaptacion_payload_400_para_modelos_estrictos():
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append(body)
        if len(seen) == 1:
            return httpx.Response(400, json={"error": {"message": "unsupported parameter temperature"}})
        assert "temperature" not in body and "response_format" not in body and "max_completion_tokens" in body
        assert body["messages"] == [{"role": "user", "content": "sys\n\nuser"}]
        return json_response("adaptado")

    provider = AiProvider("o", {"provider": "openai", "base_url": "", "think": True, "max_tokens": 300}, http_client=mock_client(handler))
    assert provider.chat("sys", "user", "gpt-5", 0.3, json_mode=True) == "adaptado"
    assert len(seen) == 2 and seen[0]["temperature"] == 0.3 and seen[0]["max_tokens"] == 300


def test_proveedor_meta_anthropic_azure_ollama():
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append({"url": str(request.url), "headers": dict(request.headers), "body": json.loads(request.content) if request.content else None})
        url = str(request.url)
        if "api.meta.ai" in url:
            return json_response("muse ok")
        if "anthropic.com" in url:
            return httpx.Response(200, json={"content": [{"type": "thinking", "thinking": "pienso"}, {"type": "text", "text": "claude ok"}],
                                             "stop_reason": "end_turn"})
        if "openai.azure.com" in url:
            return json_response("azure ok")
        if url.endswith("/api/chat"):
            return httpx.Response(200, json={"message": {"content": "ollama ok", "thinking": "th"}, "done_reason": "stop"})
        return httpx.Response(404)

    client = mock_client(handler)
    meta = AiProvider("m", {"provider": "meta", "base_url": "", "think": False, "max_tokens": 2048}, http_client=client)
    assert meta.chat("sys", "user", "muse-spark-1.3", 0.9, json_mode=True) == "muse ok"
    body = seen[-1]["body"]
    assert seen[-1]["url"] == "https://api.meta.ai/v1/chat/completions"
    assert body["max_completion_tokens"] == 2048 and "temperature" not in body and "response_format" not in body
    assert body["reasoning_effort"] == "low" and seen[-1]["headers"].get("authorization") is None

    anth = AiProvider("a", {"provider": "anthropic", "api_key": "sk-ant", "think": True, "max_tokens": 500}, http_client=client)
    assert anth.chat("sys", "user", "claude-3-5-sonnet-20241022", 0.2, json_mode=False) == "claude ok"
    assert seen[-1]["url"] == "https://api.anthropic.com/v1/messages"
    assert seen[-1]["headers"]["x-api-key"] == "sk-ant" and seen[-1]["headers"]["anthropic-version"] == "2023-06-01"
    assert seen[-1]["body"]["system"] == "sys" and seen[-1]["body"]["max_tokens"] == 500
    assert seen[-1]["body"]["messages"] == [{"role": "user", "content": "user"}]

    az = AiProvider("az", {"provider": "azure", "base_url": "https://r.openai.azure.com", "api_key": "azkey", "think": True},
                    http_client=client)
    assert az.chat("sys", "user", "dep1", 0.2, json_mode=False) == "azure ok"
    assert "/openai/deployments/dep1/chat/completions?api-version=" in seen[-1]["url"]
    assert seen[-1]["headers"].get("api-key") == "azkey" and "authorization" not in seen[-1]["headers"]

    oll = AiProvider("ol", {"provider": "ollama", "base_url": "http://h:11434", "think": False, "max_tokens": 256}, http_client=client)
    assert oll.chat("sys", "user", "llama3.1", 0.2, json_mode=False) == "ollama ok"
    assert seen[-1]["url"] == "http://h:11434/api/chat"
    assert seen[-1]["body"]["options"]["num_predict"] == 256 and seen[-1]["body"]["stream"] is False
    assert seen[-1]["body"]["think"] is False

    # Ollama sin API nativa (404) -> fallback transporte OpenAI
    def handler_404_native(request: httpx.Request) -> httpx.Response:
        seen.append({"url": str(request.url), "body": json.loads(request.content) if request.content else None})
        if request.url.path.endswith("/api/chat"):
            return httpx.Response(404, text="File Not Found")
        return json_response("fallback ok")

    oll2 = AiProvider("ol", {"provider": "ollama", "base_url": "http://h:11434", "think": True}, http_client=mock_client(handler_404_native))
    assert oll2.chat("sys", "user", "llama3.1", 0.2, json_mode=False) == "fallback ok"
    assert [s["url"] for s in seen[-2:]] == ["http://h:11434/api/chat", "http://h:11434/v1/chat/completions"]


def test_razonamiento_vacio_reintenta_con_mas_presupuesto():
    calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        calls.append(body)
        if len(calls) == 1:
            return httpx.Response(200, json={"choices": [{"message": {"content": "", "reasoning_content": "pensando..."},
                                                          "finish_reason": "length"}]})
        return json_response("respuesta final")

    provider = AiProvider("loc", {"provider": "custom", "base_url": "http://h/v1", "think": True, "max_tokens": 1000},
                          http_client=mock_client(handler))
    assert provider.chat("sys", "user", "deepseek-r1", 0.1) == "respuesta final"
    assert len(calls) == 2 and calls[0]["max_tokens"] == 1000 and calls[1]["max_tokens"] == 4096
    assert "chat_template_kwargs" in calls[1] and calls[0].get("chat_template_kwargs") is None

    # allow_length_empty (ping de conexión): 200 con finish_reason=length vale
    def empty_length(request: httpx.Request) -> httpx.Response:
        return json_response("", finish_reason="length")

    probe = AiProvider("p", {"provider": "custom", "base_url": "http://h/v1", "allow_length_empty": True, "think": False},
                       http_client=mock_client(empty_length))
    assert probe.chat("s", "u", "m", 0.0) == ""

    # Sin salida y con razonamiento agotado -> error explícito
    def exhausted(request: httpx.Request) -> httpx.Response:
        return json_response("", finish_reason="length", reasoning="mucho razonamiento")

    p2 = AiProvider("p", {"provider": "custom", "base_url": "http://h/v1", "think": False, "max_tokens": 500},
                    http_client=mock_client(exhausted))
    with pytest.raises(ProviderError, match="agotó la salida razonando"):
        p2.chat("s", "u", "m", 0.0)


def test_listar_modelos_probar_conexion_y_detectar_ventana():
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "embed-x"}, {"id": "chat-x", "context_length": 8192}]})
        if request.url.path.endswith("/chat/completions"):
            return json_response("pong")
        if request.url.path == "/props":
            return httpx.Response(200, json={"default_generation_settings": {"n_ctx": 1536}})
        return httpx.Response(404)

    client = mock_client(handler)
    res = list_provider_models({"provider": "custom", "api_url": "http://h:8080/v1", "model": "chat-x"}, http_client=client)
    assert res["suggested"] == "chat-x" and res["context"] == 8192
    assert [m["id"] for m in res["models"]] == ["embed-x", "chat-x"]
    assert res["endpoint"] == "http://h:8080/v1/models"

    probe = probe_provider({"provider": "custom", "api_url": "http://h:8080/v1", "model": "chat-x", "retry_delay": 0}, http_client=client)
    assert probe["ok"] is True and probe["model"] == "chat-x"
    body = json.loads(httpx.Request("POST", "http://h:8080/x").content or b"{}")  # noqa: F841 - solo sanity
    assert detect_provider_context({"provider": "custom", "api_url": "http://h:8080/v1", "model": "chat-x", "context_tokens": 0}, http_client=client) == 1536
    assert detect_provider_context({"provider": "custom", "api_url": "http://h:8080/v1", "model": "chat-x", "context_tokens": 4096}, http_client=client) == 4096
    assert "http://h:8080/props" in seen

    # Listado en Anthropic usa su cabecera
    def anth(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("x-api-key") == "sk-ant" and request.headers.get("anthropic-version") == "2023-06-01"
        return httpx.Response(200, json={"data": [{"id": "claude-3-5-sonnet-20241022"}]})

    res_a = list_provider_models({"provider": "anthropic", "api_key": "sk-ant"}, http_client=mock_client(anth))
    assert res_a["suggested"] == "claude-3-5-sonnet-20241022" and res_a["context"] == 200_000


# --------------------------------------------------------------------------- registro en BD


def make_db(tmp_path):
    eng = create_engine(f"sqlite:///{(tmp_path / 'reg.db').as_posix()}")
    SQLModel.metadata.create_all(eng)
    return eng


class FakeProvider:
    """Sustituye a AiProvider en registry para probar execute_task/pipeline sin red."""
    calls: list[dict] = []
    responder = None  # callable(cfg, system, user, model, temperature, json_mode) -> str

    def __init__(self, name, cfg, **kwargs):
        self.name = name
        self.cfg = cfg

    def chat(self, system, user, model, temperature, json_mode=True):
        FakeProvider.calls.append({
            "name": self.name, "provider": self.cfg.get("provider"), "model": model, "system": system,
            "user": user, "temperature": temperature, "json_mode": json_mode, "max_tokens": self.cfg.get("max_tokens"),
            "redact": self.cfg.get("redact"),
        })
        return FakeProvider.responder(self.cfg, system, user, model, temperature, json_mode)


@pytest.fixture
def fake_provider(monkeypatch):
    FakeProvider.calls = []
    FakeProvider.responder = None
    monkeypatch.setattr(registry, "AiProvider", FakeProvider)
    return FakeProvider


def valid_analysis_json(**over):
    payload = {
        "verdict": "brute_force", "confidence": 0.9, "campaign_type": "wp",
        "framework_similarity": {"matches": [], "evidence": ""}, "mitre_attack": ["T1110"],
        "severity": "alta", "narrative": "x", "recommended_actions": [], "false_positive_risk": "bajo",
    }
    payload.update(over)
    return json.dumps(payload)


def test_registry_perfiles_cifrado_crud_y_errores(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-maestra-de-pruebas-123456")
    eng = make_db(tmp_path)
    with Session(eng) as s:
        p = registry.save_profile(s, name="local", provider="custom", api_url="http://10.0.0.5:8080",
                                  model="qwen", api_key="sk-secreta", max_tokens=1024, context_tokens=4096, timeout=60)
        assert p.id and p.api_key_encrypted and "sk-secreta" not in p.api_key_encrypted
        assert registry.profile_api_key(p) == "sk-secreta" and registry.profile_has_key(p) is True
        assert p.is_default is True

        # Editar sin clave conserva la guardada
        p2 = registry.save_profile(s, profile_id=p.id, name="local", provider="custom", api_url="http://10.0.0.5:8080",
                                   model="qwen2", api_key=None, max_tokens=1500, context_tokens=8192, timeout=90)
        assert p2.model == "qwen2" and p2.max_tokens == 1500 and registry.profile_api_key(p2) == "sk-secreta"

        p3 = registry.save_profile(s, name="publico", provider="mistral", api_url="", model="mistral-small-latest",
                                   api_key_env="CLAVE_ENV_TEST", max_tokens=2048, is_default=True)
        assert p3.is_default is True and p.id != p3.id
        s.refresh(p)
        assert p.is_default is False
        registry.set_default_profile(s, p.id)
        s.refresh(p3)
        assert p.is_default is True and p3.is_default is False

        for kwargs, msg in [
            ({"name": "local", "provider": "custom", "model": "x"}, "Ya existe"),
            ({"name": "otro", "provider": "inventado", "model": "x"}, "Proveedor no válido"),
            ({"name": "otro", "provider": "custom", "model": ""}, "modelo es obligatorio"),
            ({"name": "otro", "provider": "custom", "model": "x", "max_tokens": 0}, "max_tokens"),
            ({"name": "otro", "provider": "custom", "model": "x", "context_tokens": -1}, "context_tokens"),
            ({"name": "otro", "provider": "custom", "model": "x", "timeout": 1}, "timeout"),
        ]:
            with pytest.raises(registry.ConfigError, match=msg):
                registry.save_profile(s, **kwargs)

        # Cadenas: si el perfil está en una cadena y es el único -> no se puede borrar
        registry.save_task_config(s, "consulta_adhoc", [p.id], 0.2, False)
        with pytest.raises(registry.ConfigError, match="se quedaría sin perfiles"):
            registry.delete_profile(s, p.id)
        registry.save_task_config(s, "consulta_adhoc", [p.id, p3.id], 0.2, False)
        registry.delete_profile(s, p.id)
        assert registry.get_profile(s, p.id) is None
        cfg = registry.task_config(s, "consulta_adhoc")
        assert [x.id for x in cfg["profiles"]] == [p3.id]


def test_seed_desde_yaml_y_ejecucion_con_fallo_y_ventana(tmp_path, monkeypatch, fake_provider):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-maestra-de-pruebas-123456")
    monkeypatch.setenv("SEED_TEST_KEY", "sk-de-env")
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "ai.yaml").write_text(
        "providers:\n"
        "  p1:\n    base_url: 'http://10.0.0.9:8080'\n    api_key_env: 'SEED_TEST_KEY'\n    privacy: local\n    models: ['m1', 'm2']\n"
        "  p2:\n    base_url: 'https://api.mistral.ai/v1'\n    api_key_env: 'NO_EXISTE'\n    privacy: public\n    redact: true\n    models: ['mistral-small-latest']\n"
        "tasks:\n"
        "  analisis_profundo:\n    chain: ['p1:m2', 'p2:mistral-small-latest']\n    temperature: 0.1\n"
        "  triage_diario:\n    chain: ['p1:m1']\n    temperature: 0.1\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(registry, "BASE_DIR", tmp_path)
    eng = make_db(tmp_path)
    with Session(eng) as s:
        assert registry.seed_from_yaml_if_empty(s) is True
        assert registry.seed_from_yaml_if_empty(s) is False  # idempotente
        profiles = registry.list_profiles(s)
        by_name = {p.name: p for p in profiles}
        assert set(by_name) == {"p1", "p1:m2", "p2"}
        assert by_name["p1"].model == "m1" and by_name["p1:m2"].model == "m2"
        assert by_name["p1"].provider == "custom" and by_name["p2"].provider == "mistral"
        assert by_name["p1"].api_key_encrypted and "sk-de-env" not in by_name["p1"].api_key_encrypted
        assert registry.profile_api_key(by_name["p1"]) == "sk-de-env"
        assert by_name["p1"].is_default is True and by_name["p2"].is_default is False

        cfg = registry.task_config(s, "analisis_profundo")
        assert [p.name for p in cfg["profiles"]] == ["p1:m2", "p2"]
        assert cfg["temperature"] == 0.1 and cfg["think"] is False
        # Tarea sin cadena -> perfil predeterminado
        fallback = registry.task_config(s, "consulta_adhoc")
        assert [p.name for p in fallback["profiles"]] == ["p1"]

        # --- execute_task JSON con fallback y log de llamadas
        p1 = by_name["p1:m2"]
        p2 = by_name["p2"]
        p1.context_tokens = 4096
        p1.max_tokens = 800
        p2.context_tokens = 100000
        s.add(p1); s.add(p2)
        registry.save_task_config(s, "analisis_profundo", [p1.id, p2.id], 0.15, False)

        def responder(cfg, system, user, model, temperature, json_mode):
            if cfg["provider"] == "custom":
                raise ProviderError("HTTP 500 de p1-m2: caído")
            assert cfg["redact"] is True  # mistral público: redacta
            return valid_analysis_json(confidence=0.77)

        fake_provider.responder = responder
        res = registry.execute_task("analisis_profundo", "sys", "contexto con 1.2.3.4", validators={"analisis_profundo": CampaignAnalysis}, session=s)
        assert res["provider"] == "p2" and res["model"] == "mistral-small-latest"
        assert isinstance(res["validated"], CampaignAnalysis) and res["validated"].confidence == 0.77
        assert res["window"] == 100000 and res["clipped"] is False
        assert [c["name"] for c in fake_provider.calls] == ["p1:m2", "p2"]
        assert fake_provider.calls[0]["temperature"] == 0.15 and fake_provider.calls[0]["json_mode"] is True
        assert fake_provider.calls[0]["redact"] is False and fake_provider.calls[1]["redact"] is True
        logs = list(s.exec(select(LlmCallLog).order_by(LlmCallLog.id)).all())
        assert [(l.profile, l.ok) for l in logs] == [("p1:m2", False), ("p2", True)]
        assert logs[1].task == "analisis_profundo" and logs[1].prompt_tokens_est > 0 and logs[1].max_tokens >= 256
        assert logs[0].error and "HTTP 500" in logs[0].error

        # --- ventana pequeña: window_fit recorta y avisa
        fake_provider.calls.clear()
        p1.context_tokens = 600
        p1.max_tokens = 2048
        s.add(p1)
        registry.save_task_config(s, "analisis_profundo", [p1.id], 0.1, False)

        def ok_responder(cfg, system, user, model, temperature, json_mode):
            return valid_analysis_json()

        fake_provider.responder = ok_responder
        huge_user = "dato " * 3000
        res2 = registry.execute_task("analisis_profundo", "sys", huge_user, validators={"analisis_profundo": CampaignAnalysis}, session=s)
        assert res2["clipped"] is True and res2["window"] == 600 and res2["max_tokens"] <= 240
        assert "Ajustado a la ventana del modelo (600 tokens)" in res2["notice"]
        assert "[contexto recortado" in fake_provider.calls[-1]["user"]
        assert len(fake_provider.calls[-1]["user"]) < len(huge_user)


def test_pipeline_map_reduce_para_modelos_pequenos(tmp_path, monkeypatch, fake_provider):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-maestra-de-pruebas-123456")
    eng = make_db(tmp_path)
    with Session(eng) as s:
        p = registry.save_profile(s, name="mini", provider="custom", api_url="http://10.0.0.9:8080", model="mini",
                                  api_key="", max_tokens=2048, context_tokens=500, timeout=30)
        registry.save_task_config(s, "consulta_adhoc", [p.id], 0.2, False)

        def responder(cfg, system, user, model, temperature, json_mode):
            assert json_mode is False
            if "PARCIALES:" in user or "PARCIALES:" in system:
                return "FINAL COMBINADO"
            if "Parte" in user:
                return "parcial " + user.splitlines()[0][-30:]
            return "directo"

        fake_provider.responder = responder
        progress: list[tuple] = []
        big = "contexto enorme " * 800
        parts = ["bloque A " * 100, "bloque B " * 100, "bloque C " * 100]
        res = registry.execute_task(
            "consulta_adhoc", "eres analista", big, mode="text", parts=parts,
            part_header="Parte {i}/{n} del resumen:", session=s,
            on_progress=lambda done, total, phase: progress.append((done, total, phase)),
        )
        assert res["text"] == "FINAL COMBINADO"
        assert res["pipeline"]["used"] is True and res["pipeline"]["parts"] == 3 and res["pipeline"]["failed"] == 0
        assert res["pipeline"]["calls"] == 4  # 3 map + 1 reduce
        assert len([c for c in fake_provider.calls if c["user"].startswith("Parte ")]) == 3
        assert sum(1 for c in fake_provider.calls if "PARCIALES:" in c["user"]) == 1
        assert sum(1 for c in fake_provider.calls if "Fusiónalas" in c["system"]) == 1
        assert ("partes" in [ph for _, _, ph in progress]) and ("fusión" in [ph for _, _, ph in progress])
        assert progress[-1] == (3, 3, "fusión") or progress[-1][2] == "fusión"

        # Una parte falla: se anota y sigue; fusión local si falla el reduce
        fake_provider.calls.clear()
        state = {"n": 0}

        def flaky(cfg, system, user, model, temperature, json_mode):
            if "PARCIALES:" in user:
                raise ProviderError("reduce caído")
            state["n"] += 1
            if state["n"] == 2:
                raise ProviderError("parte 2 caída")
            return "parcial " + str(state["n"])

        fake_provider.responder = flaky
        res2 = registry.execute_task("consulta_adhoc", "sys", big, mode="text", parts=parts, session=s)
        assert res2["pipeline"]["used"] is True and res2["pipeline"]["failed"] == 1
        assert res2["pipeline"]["warnings"] and "Fusión" in res2["pipeline"]["warnings"][-1]
        assert "parcial 1" in res2["text"] and "parcial 3" in res2["text"]  # concatenación local

        # Cancelación entre partes
        res3_calls = {"n": 0}

        def should_stop():
            res3_calls["n"] += 1
            return res3_calls["n"] > 1

        with pytest.raises(Exception, match="cancelado"):
            registry.execute_task("consulta_adhoc", "sys", big, mode="text", parts=parts, session=s, should_stop=should_stop)


def test_cerrojo_global_y_espera(tmp_path, monkeypatch, fake_provider):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-maestra-de-pruebas-123456")
    eng = make_db(tmp_path)
    now = datetime.now(timezone.utc)
    with Session(eng) as s:
        with registry.llm_lock(s, "owner-1", "tarea-1", wait=0):
            # Otro propietario no puede entrar con wait=0
            with pytest.raises(Exception, match="en curso"):
                with registry.llm_lock(s, "owner-2", "tarea-2", wait=0):
                    pass  # pragma: no cover
        # Al salir se libera
        with registry.llm_lock(s, "owner-2", "tarea-2", wait=0):
            pass

        # Cerrojo caducado se toma
        row = s.get(LlmLock, 1) or LlmLock(id=1)
        row.owner = "muerto"; row.task_name = "vieja"; row.started_at = now; row.expires_at = 0.0
        s.add(row); s.commit()
        with registry.llm_lock(s, "owner-3", "tarea-3", wait=0):
            assert s.get(LlmLock, 1).owner == "owner-3"
        s.refresh(s.get(LlmLock, 1))
        assert s.get(LlmLock, 1).owner == ""

        # execute_task con el cerrojo ocupado por otro -> AiError
        p = registry.save_profile(s, name="p", provider="custom", api_url="http://h/v1", model="m", api_key="",
                                  context_tokens=4096)
        registry.save_task_config(s, "consulta_adhoc", [p.id], 0.2, False)
        row = s.get(LlmLock, 1)
        row.owner = "otro"; row.task_name = "triage"; row.started_at = now
        row.expires_at = now.timestamp() + 600
        s.add(row); s.commit()
        monkeypatch.setenv("LLM_LOCK_WAIT", "0")
        with pytest.raises(Exception, match="Otro trabajo de IA está en curso"):
            registry.execute_task("consulta_adhoc", "sys", "hola", mode="text", session=s)
        # Liberar y ejecutar
        row = s.get(LlmLock, 1)
        row.expires_at = 0.0
        s.add(row); s.commit()
        fake_provider.responder = lambda *a, **k: "respuesta"
        res = registry.execute_task("consulta_adhoc", "sys", "hola", mode="text", session=s)
        assert res["text"] == "respuesta"
