"""Tests de la capa IA: esquemas, sanitizer, cliente HTTP, router con fallback y análisis."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlmodel import Session, SQLModel, select

from ai import router as ai_router
from ai.client import AiProvider, ProviderError
from ai.router import AiError, TriageSummary, _extract_json
from ai.sanitizer import sanitize, sanitize_ip
from ai.schemas import CampaignAnalysis, ChunkExtraction, FrameworkMatch, Indicator, OsintReport
from app.models import AiAnalysis, Campaign, Tenant, Zone


def valid_payload(**overrides):
    payload = {
        "verdict": "brute_force",
        "confidence": 0.9,
        "campaign_type": "wordpress_bruteforce",
        "framework_similarity": {"matches": ["ARTEX"], "evidence": "UA y paths de fuerza bruta"},
        "mitre_attack": ["T1110"],
        "severity": "alta",
        "narrative": "## Resumen\nAtaque de fuerza bruta.",
        "recommended_actions": ["Bloquear IP"],
        "false_positive_risk": "bajo",
    }
    payload.update(overrides)
    return payload


# --------------------------------------------------------------------------- schemas


def test_campaign_analysis_valida_y_normaliza():
    m = CampaignAnalysis.model_validate(valid_payload(
        verdict="brute-force", severity="high", false_positive_risk="low", confidence="85%",
        framework_similarity={"matches": "ARTEX", "evidence": None},
        mitre_attack="T1110", recommended_actions=[" bloquear ", "", "bloquear", "revisar"],
    ))
    assert m.verdict == "brute_force"
    assert m.confidence == 0.85
    assert m.severity == "alta" and m.false_positive_risk == "bajo"
    assert isinstance(m.framework_similarity, FrameworkMatch)
    assert m.framework_similarity.matches == ["ARTEX"] and m.framework_similarity.evidence == ""
    assert m.mitre_attack == ["T1110"]
    assert m.recommended_actions == ["bloquear", "revisar"]
    # Campos opcionales ausentes toman su valor por defecto
    minimal = CampaignAnalysis.model_validate({
        "verdict": "unknown", "confidence": 0.1, "campaign_type": "", "severity": "baja",
        "narrative": "", "false_positive_risk": "alto",
    })
    assert minimal.campaign_type == "" and minimal.mitre_attack == [] and minimal.recommended_actions == []
    assert minimal.framework_similarity.matches == []
    # confianza 0-100 se convierte a 0-1
    assert CampaignAnalysis.model_validate(valid_payload(confidence=60)).confidence == 0.6


@pytest.mark.parametrize("override", [
    {"verdict": "hackeado"},
    {"confidence": 150},
    {"confidence": -0.1},
    {"confidence": "mucha"},
    {"severity": "extrema"},
    {"false_positive_risk": "quizas"},
    {"severity": None},
])
def test_campaign_analysis_rechaza_invalidos(override):
    with pytest.raises(ValidationError):
        CampaignAnalysis.model_validate(valid_payload(**override))


def test_triage_summary():
    t = TriageSummary.model_validate({"campaign_id": " cmp-1 ", "priority": "2", "one_liner": " ojo "})
    assert t.campaign_id == "cmp-1" and t.priority == 2 and t.one_liner == "ojo"
    for bad in (0, 6, "alta"):
        with pytest.raises(ValidationError):
            TriageSummary.model_validate({"campaign_id": "x", "priority": bad, "one_liner": ""})


# --------------------------------------------------------------------------- sanitizer


def test_sanitize_ips_y_texto():
    assert sanitize_ip("1.2.3.4") == "1.2.x.x"
    assert sanitize_ip("2001:db8:1234::1") == "2001:db8::x"
    assert sanitize_ip("no-es-ip") == "invalid"
    raw = json.dumps({
        "target": "http://1.2.3.4/wp-login.php",
        "ips": ["203.0.113.55", "2001:db8::1"],
        "window": "2026-12-27 22:00:00 -> 23:00:00 UTC",
        "n": 5,
    })
    out = sanitize(raw)
    assert "1.2.3.4" not in out and "203.0.113.55" not in out and "2001:db8::1" not in out
    assert "1.2.x.x" in out and "203.0.x.x" in out and "2001:db8::x" in out
    # Las horas y otros textos con ":" no se tocan
    assert "22:00:00" in out and "23:00:00" in out
    assert sanitize(None) == ""


# --------------------------------------------------------------------------- cliente HTTP


def test_provider_chat_reintenta_sin_response_format_y_cabeceras(monkeypatch):
    monkeypatch.setenv("TEST_AI_KEY", "secreto123")
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append({"url": str(request.url), "auth": request.headers.get("authorization"), "body": body})
        if "response_format" in body:
            return httpx.Response(400, json={"error": "response_format unsupported"})
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"ok": true}'}}]})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    provider = AiProvider("local", {"base_url": "http://ia.local:8888/v1/", "api_key_env": "TEST_AI_KEY"}, http_client=client)
    assert provider.redact is False and provider.api_key == "secreto123"
    content = provider.chat("sys", "user", "model-x", 0.1)
    assert content == '{"ok": true}'
    assert len(seen) == 2
    assert seen[0]["url"] == "http://ia.local:8888/v1/chat/completions"
    assert seen[0]["auth"] == "Bearer secreto123"
    assert seen[0]["body"]["response_format"] == {"type": "json_object"}
    assert "response_format" not in seen[1]["body"]
    assert seen[0]["body"]["model"] == "model-x"
    assert seen[0]["body"]["messages"][0] == {"role": "system", "content": "sys"}
    assert seen[0]["body"]["messages"][1] == {"role": "user", "content": "user"}


def test_provider_publico_redacta_por_defecto_y_omite_change_me(monkeypatch):
    monkeypatch.setenv("TEST_AI_KEY", "change_me")
    public = AiProvider("pub", {"base_url": "https://api.example/v1", "api_key_env": "TEST_AI_KEY", "privacy": "public"})
    assert public.redact is True and public.api_key == ""
    assert "Authorization" not in public._headers()
    local = AiProvider("loc", {"base_url": "http://lan/v1", "api_key_env": "NO_EXISTE_KEY", "privacy": "local"})
    assert local.redact is False and "Authorization" not in local._headers()


def test_provider_errores_http_y_respuesta_vacia():
    def fail_500(request):
        return httpx.Response(500, text="boom")

    p = AiProvider("p", {"base_url": "http://x/v1"}, http_client=httpx.Client(transport=httpx.MockTransport(fail_500)))
    with pytest.raises(ProviderError, match="HTTP 500"):
        p.chat("s", "u", "m", 0.1)

    def empty(request):
        return httpx.Response(200, json={"choices": [{"message": {"content": "   "}}]})

    p2 = AiProvider("p", {"base_url": "http://x/v1"}, http_client=httpx.Client(transport=httpx.MockTransport(empty)))
    with pytest.raises(ProviderError, match="vacía"):
        p2.chat("s", "u", "m", 0.1)

    def weird(request):
        return httpx.Response(200, json={"choices": []})

    p3 = AiProvider("p", {"base_url": "http://x/v1"}, http_client=httpx.Client(transport=httpx.MockTransport(weird)))
    with pytest.raises(ProviderError, match="inesperada"):
        p3.chat("s", "u", "m", 0.1)


def test_provider_resuelve_modelo_inexistente_y_reintenta(monkeypatch):
    monkeypatch.setenv("LLM_503_RETRY_DELAY", "0")
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            seen.append("GET models")
            return httpx.Response(200, json={"data": [{"id": "modelo-real"}]})
        body = json.loads(request.content)
        seen.append(f"POST {body['model']}")
        if body["model"] == "modelo-malo":
            return httpx.Response(404, json={"error": {"message": "Model not found"}})
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"ok": true}'}}]})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    p = AiProvider("local", {"base_url": "http://ia.local:8888/v1", "retry_delay": 0}, http_client=client)
    assert p.chat("sys", "user", "modelo-malo", 0.1) == '{"ok": true}'
    assert seen == ["POST modelo-malo", "GET models", "POST modelo-real"]


def test_extract_json_tolera_vallas_y_texto_alrededor():
    raw = '```json\n{"verdict": "recon"}\n```'
    assert _extract_json(raw) == {"verdict": "recon"}
    assert _extract_json('Aquí tienes el JSON: {"a": 1} fin') == {"a": 1}
    for bad in ("sin json", "[1, 2]", "{roto"):
        with pytest.raises(ValueError):
            _extract_json(bad)


# --------------------------------------------------------------------------- run_task con fallback


def test_run_task_fallback_valida_y_redacta(monkeypatch):
    config = {
        "providers": {
            "local": {"base_url": "http://local/v1", "privacy": "local", "redact": False},
            "publico": {"base_url": "https://pub/v1", "privacy": "public", "redact": True},
        },
        "tasks": {"analisis_profundo": {"chain": ["local:m-local", "publico:m-pub"], "temperature": 0.15}},
    }
    calls: list[dict] = []

    def fake_chat(self, system, user, model, temperature, json_mode=True):
        calls.append({"provider": self.name, "model": model, "user": user, "temperature": temperature, "json": json_mode})
        if self.name == "local":
            raise ProviderError("HTTP 503 de local")
        return "```json\n" + json.dumps(valid_payload(confidence=77)) + "\n```"

    monkeypatch.setattr(AiProvider, "chat", fake_chat)
    user_ctx = json.dumps({"ips": ["1.2.3.4"], "ip_target": "203.0.113.55"})
    result = ai_router.run_task("analisis_profundo", ai_router.SYSTEM_PROMPT, user_ctx,
                                ai_router.TASK_SCHEMAS, config=config)
    assert result["provider"] == "publico" and result["model"] == "m-pub"
    assert isinstance(result["validated"], CampaignAnalysis)
    assert result["validated"].confidence == 0.77
    assert [c["provider"] for c in calls] == ["local", "publico"]
    assert calls[0]["json"] is True and calls[0]["temperature"] == 0.15
    # El proveedor local recibe el contexto tal cual; el público, con IPs enmascaradas
    assert "1.2.3.4" in calls[0]["user"] and "203.0.113.55" in calls[0]["user"]
    assert "1.2.3.4" not in calls[1]["user"] and "203.0.113.55" not in calls[1]["user"]
    assert "1.2.x.x" in calls[1]["user"] and "203.0.x.x" in calls[1]["user"]


def test_run_task_prueba_siguiente_si_json_invalido_o_no_valida(monkeypatch):
    config = {
        "providers": {
            "a": {"base_url": "http://a/v1"},
            "b": {"base_url": "http://b/v1"},
            "c": {"base_url": "http://c/v1"},
        },
        "tasks": {"analisis_profundo": {"chain": ["a:m1", "b:m2", "c:m3"], "temperature": 0.1}},
    }
    responses = {
        "a": "esto no es json",
        "b": json.dumps(valid_payload(verdict="veredicto_inventado")),
        "c": json.dumps(valid_payload(verdict="recon", severity="media", confidence=0.5)),
    }

    def fake_chat(self, system, user, model, temperature, json_mode=True):
        return responses[self.name]

    monkeypatch.setattr(AiProvider, "chat", fake_chat)
    result = ai_router.run_task("analisis_profundo", "sys", "{}", ai_router.TASK_SCHEMAS, config=config)
    assert result["provider"] == "c" and result["validated"].verdict == "recon"


def test_run_task_toda_la_cadena_falla(monkeypatch):
    config = {
        "providers": {"a": {"base_url": "http://a/v1"}},
        "tasks": {"analisis_profundo": {"chain": ["a:m1", "inexistente:m2", "formato-malo"], "temperature": 0.1}},
    }

    def fake_chat(self, system, user, model, temperature, json_mode=True):
        raise ProviderError("HTTP 500 de a")

    monkeypatch.setattr(AiProvider, "chat", fake_chat)
    with pytest.raises(AiError, match="Toda la cadena 'analisis_profundo' falló"):
        ai_router.run_task("analisis_profundo", "sys", "{}", ai_router.TASK_SCHEMAS, config=config)

    with pytest.raises(AiError, match="Tarea IA no configurada"):
        ai_router.run_task("tarea_rara", "sys", "{}", ai_router.TASK_SCHEMAS, config=config)


def test_load_ai_config_real_y_errores(tmp_path):
    cfg = ai_router.load_ai_config()
    assert {"unsloth-local", "orin", "mistral-publico"} <= set(cfg["providers"])
    assert cfg["providers"]["mistral-publico"]["privacy"] == "public" and cfg["providers"]["mistral-publico"]["redact"] is True
    assert cfg["tasks"]["analisis_profundo"]["chain"][0].startswith("unsloth-local:")
    assert cfg["tasks"]["triage_diario"]["temperature"] == 0.1
    with pytest.raises(AiError, match="No se encuentra"):
        ai_router.load_ai_config(tmp_path / "no-existe.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("- no\n- es-un-mapa\n", encoding="utf-8")
    with pytest.raises(AiError, match="inválida"):
        ai_router.load_ai_config(bad)


# --------------------------------------------------------------------------- analyze_campaign / triage


class FakeResult:
    def __init__(self, rows):
        self.result_rows = rows


class FakeContextCH:
    """ClickHouse mínimo para build_campaign_context (campaña sin selector)."""

    def query(self, sql, parameters=None, **kwargs):
        if "zone_id IN {zones:Array(String)}" in sql and "client_ip IN {ips:Array(String)}" in sql:
            return FakeResult([])
        if sql.startswith("SELECT count()"):
            return FakeResult([(5,)])
        if "GROUP BY client_ip" in sql:
            return FakeResult([("1.2.3.4", 5)])
        if "GROUP BY asn" in sql:
            return FakeResult([(9009, "M247", 1, 5)])
        if "GROUP BY path" in sql:
            return FakeResult([("/wp-login.php", 5)])
        if "GROUP BY user_agent" in sql:
            return FakeResult([("ARTEX/1.0", 5)])
        if "GROUP BY method" in sql:
            return FakeResult([("POST", 5)])
        if "GROUP BY action" in sql:
            return FakeResult([("block", 5)])
        if "GROUP BY country" in sql:
            return FakeResult([("RU", 5)])
        raise AssertionError(sql)


def make_ai_db(tmp_path):
    eng = create_engine(f"sqlite:///{(tmp_path / 'ai.db').as_posix()}")
    SQLModel.metadata.create_all(eng)
    t0 = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)
    with Session(eng) as s:
        tenant = Tenant(name="alex-proyectos")
        s.add(tenant)
        s.flush()
        s.add(Zone(cf_zone_id="zone-net", domain="alexmilla.net", tenant_id=tenant.id, active=True))
        s.add(Campaign(id="cmp-ai-new", zone_id="zone-net", started_at=t0, ended_at=t0 + timedelta(minutes=5),
                       event_count=5, status="new", severity="media"))
        s.add(Campaign(id="cmp-ai-conf", zone_id="zone-net", started_at=t0, ended_at=t0 + timedelta(minutes=5),
                       event_count=5, status="confirmed", severity="media"))
        s.commit()
    return eng


def test_analyze_campaign_pipeline_de_agentes_guarda_analisis_y_marca_analyzed(tmp_path, monkeypatch):
    eng = make_ai_db(tmp_path)
    calls: list[dict] = []

    def fake_run_task(task, system, user, validators, config=None, **kwargs):
        calls.append({"task": task, "system": system, "user": json.loads(user)})
        if task == "extraccion_indicadores":
            chunk = json.loads(user)
            ind = Indicator(type="ip", value="1.2.3.4", role="scanner_ip", count=5,
                            confidence=0.8, suggested_ioc=True, source="logs")
            validated = ChunkExtraction(summary="tráfico de prueba", indicators=[ind],
                                        behaviors=["5 eventos desde 1.2.3.4"], evidence=[])
        elif task == "osint_campania":
            validated = OsintReport(status="skipped", queries=[], findings=[], known_campaigns=[],
                                    summary="", limitations=["sin resultados"])
        else:
            validated = CampaignAnalysis.model_validate(valid_payload())
        return {"provider": "fake-local", "model": "modelo-1", "validated": validated,
                "tools_used": task == "osint_campania"}

    monkeypatch.setattr(ai_router, "run_task", fake_run_task)
    with Session(eng) as s:
        analysis = ai_router.analyze_campaign("cmp-ai-new", session=s, ch=FakeContextCH())
        assert analysis.id is not None and analysis.campaign_id == "cmp-ai-new"
        assert analysis.provider == "fake-local" and analysis.model == "modelo-1"
        assert analysis.verdict == "brute_force" and analysis.confidence == 0.9
        payload = json.loads(analysis.payload)
        assert payload["verdict"] == "brute_force" and payload["mitre_attack"] == ["T1110"]
        assert payload["framework_similarity"]["matches"] == ["ARTEX"]
        # Si el analista no repite indicadores, se conservan los del extractor
        assert payload["indicators"] and payload["indicators"][0]["value"] == "1.2.3.4"
        assert analysis.created_at.tzinfo is not None
        tasks = [c["task"] for c in calls]
        assert tasks[0] == "extraccion_indicadores" and tasks[-1] == "analisis_profundo"
        assert "osint_campania" in tasks
        analyst_call = calls[-1]
        assert analyst_call["system"] == ai_router.SYSTEM_PROMPT
        # El contexto del analista incluye los campos base y la extracción
        ctx = analyst_call["user"]
        assert ctx["campaign_id"] == "cmp-ai-new" and ctx["zone"] == "alexmilla.net"
        assert ctx["tenant"] == "alex-proyectos" and ctx["events"] == 5
        assert "related_events_same_tenant_other_zones" in ctx
        assert ctx["extracted_indicators"]["indicators"][0]["value"] == "1.2.3.4"
        # Estado: new -> analyzed
        assert s.get(Campaign, "cmp-ai-new").status == "analyzed"
        assert s.get(Campaign, "cmp-ai-conf").status == "confirmed"  # confirmada se respeta
        assert len(s.exec(select(AiAnalysis)).all()) == 1

        # Una campaña confirmada se puede re-analizar sin cambiar su estado
        analysis2 = ai_router.analyze_campaign("cmp-ai-conf", session=s, ch=FakeContextCH())
        assert analysis2.campaign_id == "cmp-ai-conf"
        assert s.get(Campaign, "cmp-ai-conf").status == "confirmed"
        assert len(s.exec(select(AiAnalysis).where(AiAnalysis.campaign_id == "cmp-ai-conf")).all()) == 1


def test_analyze_campaign_errores(tmp_path, monkeypatch):
    eng = make_ai_db(tmp_path)
    with Session(eng) as s:
        with pytest.raises(AiError, match="no encontrada"):
            ai_router.analyze_campaign("no-existe", session=s, ch=FakeContextCH())

        class BrokenCH:
            def query(self, *a, **k):
                raise RuntimeError("ClickHouse caído")

        with pytest.raises(AiError, match="contexto"):
            ai_router.analyze_campaign("cmp-ai-new", session=s, ch=BrokenCH())

        def failing_run_task(*args, **kwargs):
            raise AiError("Toda la cadena falló")

        # v0.0.0.16: si la cadena IA falla, el analista guarda el informe de respaldo
        # determinista con la evidencia (el job nunca queda sin resultado).
        monkeypatch.setattr(ai_router, "run_task", failing_run_task)
        fallback_analysis = ai_router.analyze_campaign("cmp-ai-new", session=s, ch=FakeContextCH())
        assert fallback_analysis.provider == "fallback"
        payload = json.loads(fallback_analysis.payload)
        assert payload["analysis_fallback"] is True
        assert payload["verdict"] == "unknown" and payload["confidence"] == 0.0
        assert s.get(Campaign, "cmp-ai-new").status == "analyzed"
        saved = s.exec(select(AiAnalysis).where(AiAnalysis.campaign_id == "cmp-ai-new")).all()
        assert len(saved) == 1 and saved[0].provider == "fallback"


def test_triage_campaigns(tmp_path, monkeypatch):
    eng = make_ai_db(tmp_path)

    def fake_run_task(task, system, user, validators, config=None):
        ctx = json.loads(user)
        return {"provider": "local", "model": "mini",
                "validated": TriageSummary(campaign_id=ctx["campaign_id"], priority=2, one_liner="fuerza bruta activa")}

    monkeypatch.setattr(ai_router, "run_task", fake_run_task)
    with Session(eng) as s:
        results = ai_router.triage_campaigns(session=s, ch=FakeContextCH())
        assert len(results) == 1  # solo la campaña en estado new
        assert results[0] == {
            "campaign_id": "cmp-ai-new", "zone_id": "zone-net", "priority": 2,
            "one_liner": "fuerza bruta activa", "provider": "local", "model": "mini", "error": None,
        }

        def broken(*args, **kwargs):
            raise AiError("sin proveedores")

        monkeypatch.setattr(ai_router, "run_task", broken)
        results = ai_router.triage_campaigns(session=s, ch=FakeContextCH())
        assert results[0]["priority"] is None and "sin proveedores" in results[0]["error"]
