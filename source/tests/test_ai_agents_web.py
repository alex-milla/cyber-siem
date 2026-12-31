"""Tests web de agentes pequeños, chat append-only y guardado manual de IoCs (v0.0.0.9)."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

import pytest
from sqlmodel import Session, select

from ai import agents
from app.models import AiAnalysis, AgentArtifact, CampaignChatMessage, Ioc
from app.timeutils import utcnow
from tests.web_fakes import build_web_env, wait_job


@pytest.fixture
def env(tmp_path, monkeypatch):
    return build_web_env(tmp_path, monkeypatch)


def _job_id(location: str) -> int:
    m = re.search(r"[?&]job=(\d+)", location)
    assert m, location
    return int(m.group(1))


EXTENDED_PAYLOAD = {
    "verdict": "recon", "confidence": 0.85, "campaign_type": "sensitive_path_probe",
    "framework_similarity": {"matches": ["escáneres clásicos"], "evidence": "paths /wp-config"},
    "mitre_attack": ["T1083"], "severity": "media",
    "narrative": "## Resumen\nSondeo de backups.",
    "recommended_actions": ["Bloquear /wp-config backups"],
    "false_positive_risk": "bajo",
    "summary": "Sondeo de configuración de WordPress",
    "indicators": [
        {"type": "path", "value": "/wp-config.php.bak", "role": "target_path", "count": 12,
         "confidence": 0.9, "source": "logs", "tags": ["backup"], "suggested_ioc": True},
        {"type": "user_agent", "value": "ARTEX/1.0", "role": "user_agent", "count": 12,
         "confidence": 0.7, "source": "logs", "tags": [], "suggested_ioc": True},
    ],
    "observed_evidence": [{"claim": "Sondeo de backups", "evidence": "12 eventos a /wp-config.php.*",
                           "confidence": 0.9, "source": "logs"}],
    "known_campaigns": [{"name": "scan-wp-config", "confidence": 0.8, "evidence": "path similar",
                         "source_url": "https://example.test/report"}],
    "osint_findings": [{"indicator": "/wp-config.php.bak", "summary": "visto en <script>alert(1)</script>",
                        "source_url": "https://example.test/report", "source_title": "Reporte",
                        "date": "2026-12-01", "known_campaign": "scan-wp-config", "confidence": 0.8,
                        "verified": True}],
    "mitre_details": [{"id": "T1083", "tactic": "Discovery", "evidence": "enumeración de archivos"}],
    "limitations": ["Sin method/status en los logs de firewall"],
    "ioc_candidates": [{"type": "path", "value": "/wp-config.php.bak", "confidence": 0.9,
                        "reason": "backup de configuración"}],
    "hunting_ideas": ["Buscar peticiones 200 a /wp-config.php.* en los últimos 7 días"],
    "osint_status": "ok",
    "coverage": {"events_total": 25, "events_sampled": 25, "sample_strategy": "todos"},
}


# --------------------------------------------------------------------------- UI


def test_ui_agentes_chat_y_guardado_ioc_por_rol(env):
    cid = env.campaigns["net"]
    env.login("analyst")
    r = env.client.get(f"/campaigns/{cid}")
    assert r.status_code == 200
    html = r.text
    for agent_id in ("extractor_indicadores", "osint_web", "analista_campana"):
        assert f'action="/campaigns/{cid}/agents/{agent_id}"' in html
    assert f'action="/campaigns/{cid}/analyze"' in html
    assert f'action="/campaigns/{cid}/chat"' in html
    assert 'id="chat"' in html and "Chat de ampliación" in html
    # El chat está justo debajo de Resumen + Agentes IA, antes del análisis y resto de módulos
    assert html.index('id="agentes"') < html.index('id="chat"') < html.index('id="analisis"')
    # v0.0.0.19: evidencia (con el contexto fusionado) antes del chat; sin sección #contexto
    assert html.index('id="evidencia"') < html.index('id="chat"')
    assert html.index('id="chat"') < html.index('id="indicadores"') < html.index('id="osint"')
    assert 'id="contexto"' not in html
    assert "Agentes IA (a petición)" in html and "Extraer indicadores" in html
    assert "Buscar en campañas conocidas" in html and "Generar informe" in html

    # Cliente: sin botones de escritura (ni analyze/agents/chat/iocs)
    env.login("client")
    cli_cid = env.campaigns["cli"]
    r = env.client.get(f"/campaigns/{cli_cid}")
    assert r.status_code == 200
    html = r.text
    assert f'action="/campaigns/{cli_cid}/agents/' not in html
    assert f'action="/campaigns/{cli_cid}/analyze"' not in html
    assert f'action="/campaigns/{cli_cid}/chat"' not in html
    assert "Solo administradores o analistas pueden lanzar el análisis con IA" in html
    assert "Solo administradores y analistas pueden escribir en el chat" in html


def test_render_informe_ampliado_y_payload_antiguo(env):
    cid = env.campaigns["net"]
    with Session(env.engine) as s:
        s.add(AiAnalysis(
            campaign_id=cid, provider="unsloth-local", model="nemotron",
            verdict="recon", confidence=0.85,
            payload=json.dumps(EXTENDED_PAYLOAD, ensure_ascii=False), created_at=utcnow(),
        ))
        s.commit()
    env.login("analyst")
    r = env.client.get(f"/campaigns/{cid}")
    assert r.status_code == 200
    html = r.text
    assert "Sondeo de configuración de WordPress" in html
    assert "Evidencia observada" in html and "MITRE ATT&amp;CK con evidencia" in html
    assert "Limitaciones" in html and "Sin method/status en los logs de firewall" in html
    assert "IoCs candidatos (guardado manual)" in html and "Guardar IoC" in html
    assert f'action="/campaigns/{cid}/iocs"' in html
    assert 'name="type" value="path_pattern"' in html
    assert 'name="type" value="user_agent"' in html
    assert "OSINT y campañas conocidas" in html and "https://example.test/report" in html
    # El HTML de un hallazgo OSINT se escapa
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
    # El análisis antiguo (ya existente en el entorno) sigue renderizando sin error
    old = env.client.get(f"/campaigns/{env.campaigns['aie']}")
    assert old.status_code == 200 and "Análisis IA" in old.text


def test_render_artefacto_extractor_error_y_osint_skipped(env):
    cid = env.campaigns["net"]
    t0 = datetime(2026, 12, 29, 21, 0, tzinfo=timezone.utc)
    with Session(env.engine) as s:
        s.add(AgentArtifact(
            campaign_id=cid, agent_id="extractor_indicadores", provider="", model="",
            payload=json.dumps({
                "status": "error",
                "reason": "El agente extractor no pudo analizar ningún trozo: la respuesta no contiene un objeto JSON válido",
                "warnings": ["Trozo 1/2 falló: sin JSON"],
                "coverage": {"chunks_total": 2, "chunks_ok": 0, "events_total": 8, "events_sampled": 8},
            }), created_at=t0,
        ))
        s.add(AgentArtifact(
            campaign_id=cid, agent_id="osint_web", provider="", model="",
            payload=json.dumps({"status": "skipped", "reason": "Extracción falló: sin JSON válido",
                                "findings": [], "known_campaigns": []}), created_at=t0,
        ))
        s.commit()
    env.login("analyst")
    r = env.client.get(f"/campaigns/{cid}")
    assert r.status_code == 200
    html = r.text
    assert "La extracción de indicadores falló" in html
    assert "no contiene un objeto JSON válido" in html
    assert "Trozo 1/2 falló: sin JSON" in html
    assert "Extracción falló: sin JSON válido" in html
    assert "Cobertura: 0/2 trozos" in html


def test_render_informe_fallback_y_warning_en_job(env, monkeypatch):
    from ai import router as ai_router

    cid = env.campaigns["net"]
    fallback_payload = {
        "verdict": "unknown", "confidence": 0.0, "campaign_type": "informe_automatico",
        "framework_similarity": {}, "mitre_attack": [], "severity": "media",
        "narrative": "## Resumen\nInforme automático de respaldo.", "recommended_actions": [],
        "false_positive_risk": "medio", "summary": "Informe automático de respaldo",
        "indicators": [{"type": "ip", "value": "1.2.3.4", "role": "scanner_ip", "count": 2,
                        "confidence": 0.8, "source": "logs", "tags": [], "suggested_ioc": True, "notes": ""}],
        "analysis_fallback": True, "fallback_reason": "ValidationError: el JSON no tiene forma de CampaignAnalysis",
    }

    def fake_analyze(campaign_id, *, session=None, ch=None, config=None, **kwargs):
        with Session(env.engine) as s:
            analysis = AiAnalysis(campaign_id=campaign_id, provider="fallback", model="evidencia+agentes",
                                  verdict="unknown", confidence=0.0,
                                  payload=json.dumps(fallback_payload, ensure_ascii=False),
                                  created_at=utcnow())
            s.add(analysis); s.commit(); s.refresh(analysis)
            return analysis

    monkeypatch.setattr(ai_router, "analyze_campaign", fake_analyze)
    env.login("analyst")
    r = env.client.post(f"/campaigns/{cid}/analyze")
    assert r.status_code == 303
    job = wait_job(env.client, _job_id(r.headers["location"]))
    assert job["status"] == "done" and job["kind"] == "analyze_campaign"
    assert job["result"]["analyst_fallback"] is True
    assert any("respaldo automático" in w for w in job["result"]["warnings"])
    r = env.client.get(f"/campaigns/{cid}")
    assert r.status_code == 200
    assert "Informe generado automáticamente (respaldo)" in r.text
    assert "el JSON no tiene forma de CampaignAnalysis" in r.text
    assert "Proveedor <strong>fallback</strong>" in r.text


# --------------------------------------------------------------------------- jobs de agentes / API


def test_run_agent_job_permisos_y_api(env, monkeypatch):
    cid = env.campaigns["net"]
    seen: list[tuple] = []

    def fake_single(agent_id, campaign_id, **kwargs):
        seen.append((agent_id, campaign_id))
        return {"agent_id": agent_id, "artifact_id": 1, "status": "ok", "indicators": 2,
                "provider": "fake", "model": "m"}

    monkeypatch.setattr(agents, "run_single_agent", fake_single)
    env.login("analyst")
    r = env.client.post(f"/campaigns/{cid}/agents/extractor_indicadores")
    assert r.status_code == 303
    loc = r.headers["location"]
    assert loc.startswith(f"/campaigns/{cid}?") and "ok=agent_queued" in loc and loc.endswith("#agentes")
    job = wait_job(env.client, _job_id(loc))
    assert job["status"] == "done" and job["kind"] == "run_agent"
    assert job["result"]["agent_id"] == "extractor_indicadores" and job["result"]["indicators"] == 2
    assert seen == [("extractor_indicadores", cid)]

    assert env.client.post(f"/campaigns/{cid}/agents/no-existe").status_code == 404
    other = env.campaigns["cli"]
    assert env.client.post(f"/campaigns/{other}/agents/extractor_indicadores").status_code == 404
    env.ch_available = False
    r = env.client.post(f"/campaigns/{cid}/agents/extractor_indicadores")
    assert r.status_code == 503 and "ClickHouse no disponible" in r.text
    env.ch_available = True

    # API JSON
    env.client.cookies.clear()
    assert env.client.post(f"/api/ai/campaigns/{cid}/agents/extractor_indicadores").status_code == 401
    env.login("client")
    assert env.client.post(f"/api/ai/campaigns/{cid}/agents/extractor_indicadores").status_code == 403
    env.login("analyst")
    assert env.client.post(f"/api/ai/campaigns/{other}/agents/extractor_indicadores").status_code == 404
    assert env.client.post(f"/api/ai/campaigns/{cid}/agents/no-existe").status_code == 404
    r = env.client.post(f"/api/ai/campaigns/{cid}/agents/osint_web")
    assert r.status_code == 202 and r.json()["poll_url"].startswith("/api/ai/jobs/")
    job = wait_job(env.client, r.json()["job_id"])
    assert job["status"] == "done" and job["result"]["agent_id"] == "osint_web"
    env.login("client")
    assert env.client.post(f"/campaigns/{cid}/agents/extractor_indicadores").status_code == 403


# --------------------------------------------------------------------------- chat append-only


def _fake_chat_reply(record: list | None = None):
    def fake(campaign_id, message_id, *, session, ch, config=None, use_search=False, **kwargs):
        msg = session.get(CampaignChatMessage, message_id)
        if record is not None:
            record.append((campaign_id, msg.content, use_search))
        assistant = CampaignChatMessage(
            campaign_id=campaign_id, role="assistant", author_username="IA",
            content=f"Respuesta a: {msg.content}", provider="fake-local", model="m",
            sources_json=json.dumps({"sources": ["logs ClickHouse"], "contradicts_previous": False,
                                     "correction_note": "", "used_logs": 3, "web_search": bool(use_search)}),
            created_at=utcnow(),
        )
        session.add(assistant)
        session.commit()
        session.refresh(assistant)
        return assistant
    return fake


def test_chat_post_encola_job_append_only_permisos_y_api(env, monkeypatch):
    cid = env.campaigns["net"]
    record: list = []
    monkeypatch.setattr(agents, "run_campaign_chat_reply", _fake_chat_reply(record))
    env.login("analyst")
    r = env.client.post(f"/campaigns/{cid}/chat", data={"question": "  ¿Qué UA usó 1.2.3.4?  "})
    assert r.status_code == 303
    loc = r.headers["location"]
    assert loc.startswith(f"/campaigns/{cid}?") and "ok=chat_queued" in loc and loc.endswith("#chat")
    job = wait_job(env.client, _job_id(loc))
    assert job["status"] == "done" and job["kind"] == "campaign_chat"
    assert job["result"]["role"] == "assistant" and job["result"]["campaign_id"] == cid
    assert record == [(cid, "¿Qué UA usó 1.2.3.4?", False)]

    r = env.client.get(f"/campaigns/{cid}")
    assert r.status_code == 200
    assert "¿Qué UA usó 1.2.3.4?" in r.text and "Respuesta a: ¿Qué UA usó 1.2.3.4?" in r.text

    # Segunda pregunta con búsqueda web: se añade al final sin tocar lo anterior
    r = env.client.post(f"/campaigns/{cid}/chat", data={"question": "¿Y campañas conocidas?", "use_search": "1"})
    assert r.status_code == 303
    wait_job(env.client, _job_id(r.headers["location"]))
    assert record[-1] == (cid, "¿Y campañas conocidas?", True)
    with Session(env.engine) as s:
        rows = list(s.exec(select(CampaignChatMessage).where(CampaignChatMessage.campaign_id == cid)
                           .order_by(CampaignChatMessage.id)).all())
        assert [m.role for m in rows] == ["user", "assistant", "user", "assistant"]
        assert rows[0].content == "¿Qué UA usó 1.2.3.4?" and rows[1].content.startswith("Respuesta a:")

    # Validaciones y permisos HTML
    r = env.client.post(f"/campaigns/{cid}/chat", data={"question": "   "})
    assert r.status_code == 400 and "Escribe una pregunta" in r.text
    r = env.client.post(f"/campaigns/{cid}/chat", data={"question": "x" * 2001})
    assert r.status_code == 400
    other = env.campaigns["cli"]
    assert env.client.post(f"/campaigns/{other}/chat", data={"question": "hola"}).status_code == 404
    env.login("client")
    assert env.client.post(f"/campaigns/{cid}/chat", data={"question": "hola"}).status_code == 403

    # API JSON
    env.login("analyst")
    assert env.client.post(f"/api/ai/campaigns/{cid}/chat", json={"question": ""}).status_code == 400
    assert env.client.post(f"/api/ai/campaigns/{other}/chat", json={"question": "hola"}).status_code == 404
    r = env.client.post(f"/api/ai/campaigns/{cid}/chat", json={"question": "Pregunta API", "use_search": True})
    assert r.status_code == 202
    job = wait_job(env.client, r.json()["job_id"])
    assert job["status"] == "done" and job["kind"] == "campaign_chat"
    assert record[-1] == (cid, "Pregunta API", True)
    env.client.cookies.clear()
    assert env.client.post(f"/api/ai/campaigns/{cid}/chat", json={"question": "hola"}).status_code == 401
    env.login("client")
    assert env.client.post(f"/api/ai/campaigns/{cid}/chat", json={"question": "hola"}).status_code == 403


def test_admin_json_test_y_max_input_tokens(env, monkeypatch):
    from ai import registry
    from app.models import LlmCallLog, LlmProfile

    with Session(env.engine) as s:
        s.add(LlmCallLog(task="analisis_profundo", profile="perfil-json", provider="custom",
                         model="unsloth/Qwen3.5-9B-GGUF", ms=850, prompt_tokens_est=420,
                         max_tokens=512, repair_attempts=1, ok=True, created_at=utcnow()))
        s.commit()
    env.login("admin")
    r = env.client.get("/admin/ai")
    assert r.status_code == 200
    html = r.text
    assert "Probar extracción JSON" in html and "max_input_tokens" in html
    assert "Reint." in html
    with Session(env.engine) as s:
        profile = registry.save_profile(
            s, name="perfil-json", provider="custom", api_url="http://10.0.0.198:8888/v1",
            model="unsloth/Qwen3.5-9B-GGUF", max_input_tokens=4096, web_search=True,
        )
        pid = int(profile.id)
    r = env.client.get("/admin/ai")
    assert r.status_code == 200
    html = r.text
    assert f'action="/admin/ai/profiles/{pid}/json-test"' in html

    monkeypatch.setattr(registry, "test_profile_extraction", lambda p: {
        "ok": True, "profile": p.name, "model": p.model, "ms": 850, "indicators": 2,
        "prompt_tokens_est": 420, "max_tokens": 512,
        "detail": "JSON válido en 850 ms · 2 indicadores extraídos",
        "response_preview": '{"summary": "ok"}',
    })
    r = env.client.post(f"/admin/ai/profiles/{pid}/json-test")
    assert r.status_code == 200
    assert "Prueba de extracción JSON" in r.text and "JSON válido en 850 ms" in r.text
    assert "420" in r.text and "850 ms" in r.text

    # Guardar perfil con max_input_tokens desde el formulario
    data = {
        "id": str(pid), "name": "perfil-json", "provider": "custom",
        "api_url": "http://10.0.0.198:8888/v1", "model": "unsloth/Qwen3.5-9B-GGUF",
        "api_key": "", "api_key_env": "", "max_tokens": "2048", "context_tokens": "16384",
        "max_input_tokens": "6144", "timeout": "300", "web_search": "1",
    }
    r = env.client.post("/admin/ai/profiles/save", data=data)
    assert r.status_code == 303
    with Session(env.engine) as s:
        saved = s.get(LlmProfile, pid)
        assert saved.max_input_tokens == 6144 and saved.timeout == 300 and saved.web_search is True
    bad = {**data, "max_input_tokens": "-5"}
    assert env.client.post("/admin/ai/profiles/save", data=bad).status_code == 400

    # Solo admin
    env.login("analyst")
    assert env.client.post(f"/admin/ai/profiles/{pid}/json-test").status_code == 403


# --------------------------------------------------------------------------- guardado manual de IoC


def test_guardar_ioc_manual_desde_campana(env):
    cid = env.campaigns["net"]
    with Session(env.engine) as s:
        s.add(AiAnalysis(
            campaign_id=cid, provider="u", model="m", verdict="recon", confidence=0.8,
            payload=json.dumps(EXTENDED_PAYLOAD, ensure_ascii=False), created_at=utcnow(),
        ))
        s.commit()
    env.login("analyst")
    # IP normalizada (IPv6) y fuente ai
    r = env.client.post(f"/campaigns/{cid}/iocs", data={"type": "ip", "value": "2001:0db8::0001"})
    assert r.status_code == 303 and "ok=ioc_saved" in r.headers["location"]
    with Session(env.engine) as s:
        rows = list(s.exec(select(Ioc).where(Ioc.source == "ai")).all())
        assert len(rows) == 1 and rows[0].type == "ip" and rows[0].value == "2001:db8::1"
    # Duplicado: no falla y avisa
    r = env.client.post(f"/campaigns/{cid}/iocs", data={"type": "ip", "value": "2001:db8::1"})
    assert r.status_code == 303 and "ok=ioc_exists" in r.headers["location"]
    with Session(env.engine) as s:
        assert len(s.exec(select(Ioc).where(Ioc.source == "ai")).all()) == 1
    # path_pattern y user_agent
    assert env.client.post(f"/campaigns/{cid}/iocs", data={"type": "path_pattern", "value": "/wp-config.php.bak"}).status_code == 303
    assert env.client.post(f"/campaigns/{cid}/iocs", data={"type": "user_agent", "value": "ARTEX/1.0"}).status_code == 303
    # Validaciones
    assert env.client.post(f"/campaigns/{cid}/iocs", data={"type": "country", "value": "RU"}).status_code == 400
    assert env.client.post(f"/campaigns/{cid}/iocs", data={"type": "ip", "value": "no-es-ip"}).status_code == 400
    assert env.client.post(f"/campaigns/{cid}/iocs", data={"type": "ip", "value": "  "}).status_code == 400
    # Aislamiento y permisos
    assert env.client.post(f"/campaigns/{env.campaigns['cli']}/iocs", data={"type": "ip", "value": "1.2.3.4"}).status_code == 404
    env.login("client")
    assert env.client.post(f"/campaigns/{cid}/iocs", data={"type": "ip", "value": "1.2.3.4"}).status_code == 403


# --------------------------------------------------------------------------- informe a medida y tablas del chat (v0.0.0.21)


def test_custom_report_encola_job_y_valida_instrucciones(env):
    from app.models import LlmJob

    cid = env.campaigns["net"]
    env.login("analyst")
    r = env.client.post(f"/campaigns/{cid}/custom-report",
                        data={"instructions": "Informe ejecutivo sin IPs internas"})
    assert r.status_code == 303
    loc = r.headers["location"]
    assert "ok=agent_queued" in loc and "#analisis" in loc
    with Session(env.engine) as s:
        job = s.get(LlmJob, _job_id(loc))
        assert job.kind == "run_agent" and job.target == cid
        params = json.loads(job.params_json)
        assert params["agent_id"] == "informe_personalizado"
        assert params["instructions"] == "Informe ejecutivo sin IPs internas"
    # Instrucciones vacías: 400 en la propia ficha, sin job
    r = env.client.post(f"/campaigns/{cid}/custom-report", data={"instructions": "   "})
    assert r.status_code == 400 and "instrucciones" in r.text.lower()
    # Cliente sin permisos: 403
    env.login("client")
    assert env.client.post(f"/campaigns/{env.campaigns['cli']}/custom-report",
                           data={"instructions": "lo que sea"}).status_code == 403


def test_custom_report_en_la_ficha_y_su_exportacion(env):
    cid = env.campaigns["net"]
    with Session(env.engine) as s:
        s.add(AgentArtifact(
            campaign_id=cid, agent_id="informe_personalizado", provider="unsloth", model="qwen",
            payload=json.dumps({"status": "ok", "instructions": "resumen breve para el cliente",
                                "report_md": "## Informe ejecutivo\n\nResumen sin datos técnicos.",
                                "coverage": {"events_total": 12}, "warnings": []}, ensure_ascii=False),
            created_at=utcnow(),
        ))
        s.commit()
    env.login("analyst")
    r = env.client.get(f"/campaigns/{cid}")
    assert r.status_code == 200
    assert "Informes IA a medida" in r.text
    assert "resumen breve para el cliente" in r.text and "Resumen sin datos técnicos." in r.text
    assert f'export?tenant={env.tenant_a}&amp;dataset=informe_medida&amp;format=md' in r.text
    # Exportación del informe a medida
    r = env.client.get(f"/campaigns/{cid}/export", params={"dataset": "informe_medida", "format": "md"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert "Resumen sin datos técnicos." in r.text
    r = env.client.get(f"/campaigns/{cid}/export", params={"dataset": "informe_medida", "format": "json"})
    assert r.status_code == 200 and r.json()["report_md"].startswith("## Informe")
    # Sin informe a medida: 404 con mensaje accionable
    r = env.client.get(f"/campaigns/{env.campaigns['aie']}/export",
                       params={"dataset": "informe_medida", "format": "md"})
    assert r.status_code == 404 and "Informe a medida" in r.text
    # Aislamiento entre tenants
    env.login("client")
    assert env.client.get(f"/campaigns/{cid}/export",
                          params={"dataset": "informe_medida", "format": "md"}).status_code == 404


def test_chat_tabla_de_datos_render_y_csv(env):
    cid = env.campaigns["net"]
    meta = {"sources": ["logs ClickHouse"], "used_logs": 3,
            "data_table": {"title": "Top IPs de la campaña",
                           "columns": ["ip", "eventos"],
                           "rows": [["1.2.3.4", "15"], ["5.6.7.8", "10"]]}}
    with Session(env.engine) as s:
        u = CampaignChatMessage(campaign_id=cid, role="user", author_username="analyst",
                                content="Dame las IPs con sus eventos en una tabla", created_at=utcnow())
        s.add(u)
        s.commit()
        s.refresh(u)
        a = CampaignChatMessage(campaign_id=cid, role="assistant", author_username="IA",
                                content="Aquí tienes la tabla.", provider="p", model="m",
                                sources_json=json.dumps(meta, ensure_ascii=False), created_at=utcnow())
        s.add(a)
        s.commit()
        s.refresh(a)
        u_id, a_id = u.id, a.id

    env.login("analyst")
    r = env.client.get(f"/campaigns/{cid}")
    assert r.status_code == 200
    assert "Top IPs de la campaña" in r.text and "1.2.3.4" in r.text
    assert f"/campaigns/{cid}/chat/{a_id}/tabla.csv" in r.text
    # CSV de la tabla del mensaje
    r = env.client.get(f"/campaigns/{cid}/chat/{a_id}/tabla.csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "ip,eventos" in r.text and "1.2.3.4" in r.text and "5.6.7.8" in r.text
    # Mensaje del usuario (sin tabla): 404
    assert env.client.get(f"/campaigns/{cid}/chat/{u_id}/tabla.csv").status_code == 404
    # Mensaje inexistente: 404
    assert env.client.get(f"/campaigns/{cid}/chat/99999/tabla.csv").status_code == 404
    # Aislamiento: cliente de otro tenant no descarga la tabla
    env.login("client")
    assert env.client.get(f"/campaigns/{cid}/chat/{a_id}/tabla.csv").status_code == 404
