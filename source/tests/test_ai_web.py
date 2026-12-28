"""Tests web de la capa IA: botón, POST de análisis, API /api/ai y permisos."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlmodel import Session, select

from ai import router as ai_router
from ai.router import AiError
from ai.schemas import CampaignAnalysis
from app.models import AiAnalysis, Campaign
from tests.web_fakes import build_web_env, wait_job

PAYLOAD = {
    "verdict": "brute_force",
    "confidence": 0.91,
    "campaign_type": "wordpress_bruteforce",
    "framework_similarity": {"matches": ["ARTEX"], "evidence": "UA y paths de fuerza bruta"},
    "mitre_attack": ["T1110"],
    "severity": "alta",
    "narrative": "## Resumen\n**Fuerza bruta** contra `/wp-login.php`.",
    "recommended_actions": ["Bloquear ASN"],
    "false_positive_risk": "bajo",
}


@pytest.fixture
def env(tmp_path, monkeypatch):
    return build_web_env(tmp_path, monkeypatch)


def _add_campaign(env, cid="cmp-20261227-ai001", zone="zone-net", status="new") -> str:
    t0 = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)
    with Session(env.engine) as s:
        s.add(Campaign(
            id=cid, zone_id=zone, started_at=t0, ended_at=t0 + timedelta(minutes=5),
            event_count=10, status=status, severity="media",
        ))
        s.commit()
    return cid


def _fake_analyze_ok(env, calls: list | None = None):
    """Sustituye ai.router.analyze_campaign guardando el análisis en la BD de test."""

    def fake(campaign_id, *, session=None, ch=None, config=None, **kwargs):
        if calls is not None:
            calls.append(campaign_id)
        validated = CampaignAnalysis.model_validate(PAYLOAD)
        with Session(env.engine) as s:
            analysis = AiAnalysis(
                campaign_id=campaign_id, provider="fake-local", model="modelo-ia-1",
                verdict=validated.verdict, confidence=validated.confidence,
                payload=json.dumps(validated.model_dump(), ensure_ascii=False),
                created_at=datetime.now(timezone.utc),
            )
            s.add(analysis)
            campaign = s.get(Campaign, campaign_id)
            if campaign is not None and campaign.status == "new":
                campaign.status = "analyzed"
                s.add(campaign)
            s.commit()
            s.refresh(analysis)
            return analysis

    return fake


# --------------------------------------------------------------------------- UI


def test_botones_ia_solo_para_admin_y_analyst(env):
    cid = _add_campaign(env)
    env.login("analyst")
    r = env.client.get(f"/campaigns/{cid}")
    assert r.status_code == 200
    assert f'action="/campaigns/{cid}/analyze"' in r.text
    assert "Analizar con IA" in r.text and "Sin análisis IA todavía" in r.text
    r = env.client.get("/campaigns")
    assert f'action="/campaigns/{cid}/analyze"' in r.text and "Analizar con IA" in r.text

    # Cliente (otro tenant): su propia campana no tiene boton activo; la ajena da 404
    env.login("client")
    assert env.client.get(f"/campaigns/{cid}").status_code == 404
    cli_cid = env.campaigns["cli"]
    r = env.client.get(f"/campaigns/{cli_cid}")
    assert r.status_code == 200
    assert f'action="/campaigns/{cli_cid}/analyze"' not in r.text
    assert "Solo administradores o analistas pueden lanzar el análisis con IA" in r.text
    r = env.client.get("/campaigns")
    assert 'action="/campaigns/' not in r.text and "btn-disabled" in r.text


def _job_from_location(loc: str) -> int:
    import re as _re

    m = _re.search(r"[?&]job=(\d+)", loc)
    assert m, loc
    return int(m.group(1))


def test_post_analyze_ok_encola_job_y_muestra_analisis(env, monkeypatch):
    cid = _add_campaign(env)
    calls: list = []
    monkeypatch.setattr(ai_router, "analyze_campaign", _fake_analyze_ok(env, calls))
    env.login("analyst")
    r = env.client.post(f"/campaigns/{cid}/analyze")
    assert r.status_code == 303
    loc = r.headers["location"]
    assert loc.startswith(f"/campaigns/{cid}?") and "ok=queued" in loc
    job_id = _job_from_location(loc)

    # El detalle con ?job=<id> pinta el panel de progreso (el JS hace polling)
    r = env.client.get(loc)
    assert r.status_code == 200
    assert 'id="ai-job"' in r.text and f'data-url="/api/ai/jobs/{job_id}"' in r.text
    assert "/static/ai_job.js" in r.text

    job = wait_job(env.client, job_id)
    assert job["status"] == "done" and job["kind"] == "analyze_campaign" and job["progress"] == 100
    assert job["result"]["campaign_id"] == cid and job["result"]["verdict"] == "brute_force"
    assert calls == [cid]

    r = env.client.get(f"/campaigns/{cid}")
    assert r.status_code == 200
    assert "fake-local" in r.text and "modelo-ia-1" in r.text
    assert "brute_force" in r.text and "91%" in r.text and "T1110" in r.text
    assert "<h4>Resumen</h4>" in r.text and "<strong>Fuerza bruta</strong>" in r.text
    assert "Re-analizar con IA" in r.text
    with Session(env.engine) as s:
        assert s.get(Campaign, cid).status == "analyzed"

    # El trabajo es visible para su dueño/admin, no para otro usuario
    env.login("client")
    assert env.client.get(f"/api/ai/jobs/{job_id}").status_code == 404
    env.login("admin")
    assert env.client.get(f"/api/ai/jobs/{job_id}").status_code == 200


def test_post_analyze_errores_y_permisos(env, monkeypatch):
    cid = _add_campaign(env)
    other = _add_campaign(env, cid="cmp-20261227-cli9", zone="zone-cli")

    def failing(campaign_id, **kwargs):
        raise AiError("Toda la cadena 'analisis_profundo' falló. Último error: local:m -> HTTP 500")

    monkeypatch.setattr(ai_router, "analyze_campaign", failing)
    env.login("analyst")
    r = env.client.post(f"/campaigns/{cid}/analyze")
    assert r.status_code == 303
    job_id = _job_from_location(r.headers["location"])
    job = wait_job(env.client, job_id)
    assert job["status"] == "failed" and "HTTP 500" in (job["error"] or "") and "cadena" in (job["error"] or "")
    assert job["result"] is None
    with Session(env.engine) as s:
        assert s.get(Campaign, cid).status == "new"
        assert s.exec(select(AiAnalysis).where(AiAnalysis.campaign_id == cid)).first() is None
    # El detalle con el job fallido sigue pintando el panel (el JS mostrará el error)
    r = env.client.get(f"/campaigns/{cid}?job={job_id}")
    assert r.status_code == 200 and f'data-url="/api/ai/jobs/{job_id}"' in r.text

    # Sin ClickHouse: 503 controlado al encolar
    env.ch_available = False
    r = env.client.post(f"/campaigns/{cid}/analyze")
    assert r.status_code == 503 and "ClickHouse no disponible: no se puede analizar la campaña con IA" in r.text
    env.ch_available = True

    # Campaña de otro tenant: 404
    assert env.client.post(f"/campaigns/{other}/analyze").status_code == 404
    assert env.client.post("/campaigns/no-existe/analyze").status_code == 404

    # Cliente: 403
    env.login("client")
    assert env.client.post(f"/campaigns/{cid}/analyze").status_code == 403


# --------------------------------------------------------------------------- API JSON


def test_api_ai_analyze_encola_job_y_errores(env, monkeypatch):
    cid = _add_campaign(env)
    other = _add_campaign(env, cid="cmp-20261227-cli9", zone="zone-cli")

    # Sin sesión: 401 JSON
    r = env.client.post(f"/api/ai/campaigns/{cid}/analyze")
    assert r.status_code == 401 and "detail" in r.json()

    # Cliente: 403
    env.login("client")
    r = env.client.post(f"/api/ai/campaigns/{cid}/analyze")
    assert r.status_code == 403 and "detail" in r.json()

    env.login("analyst")
    # Otro tenant: 404
    assert env.client.post(f"/api/ai/campaigns/{other}/analyze").status_code == 404
    assert env.client.post("/api/ai/campaigns/no-existe/analyze").status_code == 404

    calls: list = []
    monkeypatch.setattr(ai_router, "analyze_campaign", _fake_analyze_ok(env, calls))
    r = env.client.post(f"/api/ai/campaigns/{cid}/analyze")
    assert r.status_code == 202
    data = r.json()
    assert data["job_id"] == data["id"] and data["status"] in ("queued", "running", "done")
    assert data["poll_url"] == f"/api/ai/jobs/{data['job_id']}"
    job = wait_job(env.client, data["job_id"])
    assert job["status"] == "done" and calls == [cid]
    res = job["result"]
    assert res["campaign_id"] == cid and res["provider"] == "fake-local" and res["model"] == "modelo-ia-1"
    assert res["verdict"] == "brute_force" and res["confidence"] == 0.91 and res["created_at"].endswith("Z")

    def failing(campaign_id, **kwargs):
        raise AiError("proveedores caídos")

    monkeypatch.setattr(ai_router, "analyze_campaign", failing)
    r = env.client.post(f"/api/ai/campaigns/{cid}/analyze")
    assert r.status_code == 202
    job = wait_job(env.client, r.json()["job_id"])
    assert job["status"] == "failed" and "proveedores caídos" in (job["error"] or "")

    env.ch_available = False
    r = env.client.post(f"/api/ai/campaigns/{cid}/analyze")
    assert r.status_code == 503 and "ClickHouse no disponible" in r.json()["detail"]
    env.ch_available = True


def test_cli_ia_help():
    import subprocess
    import sys

    source_dir = Path(__file__).resolve().parent.parent
    res = subprocess.run([sys.executable, "-m", "ai.router", "--help"], cwd=str(source_dir),
                         capture_output=True, text=True, timeout=60)
    assert res.returncode == 0 and "--analyze" in res.stdout and "--triage" in res.stdout
