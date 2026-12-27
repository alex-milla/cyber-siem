"""Tests web de consultas ad-hoc (/consultas y /api/ai/ask), prioridad de triaje en campañas
y resumen IA en informes."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import pytest
from sqlmodel import Session, select

from ai import router as ai_router
from ai.router import AiError
from app.models import AiQuery, Campaign
from reports import weekly
from tests.web_fakes import build_web_env, wait_job

SOURCE_DIR = None  # noqa: F841


@pytest.fixture
def env(tmp_path, monkeypatch):
    return build_web_env(tmp_path, monkeypatch)


def _fake_ask_ok(env, calls: list | None = None, answer: str = "## Respuesta\nEl dominio **alexmilla.net** lidera con 1000 peticiones."):
    counter = {"n": 0}

    def fake(question, *, user, session, ch, zone_ids=None, config=None, days=7, on_progress=None, should_stop=None):
        if not str(question or "").strip():
            raise ai_router.QuestionError("Escribe una pregunta.")
        if len(str(question).strip()) > ai_router.MAX_QUESTION_LENGTH:
            raise ai_router.QuestionError(f"La pregunta es demasiado larga (máximo {ai_router.MAX_QUESTION_LENGTH} caracteres).")
        counter["n"] += 1
        if calls is not None:
            calls.append({"question": question, "username": user.username, "zone_ids": list(zone_ids or []), "days": days})
        with Session(env.engine) as s:
            q = AiQuery(
                user_id=user.id, username=user.username, question=question.strip(), answer=answer,
                provider="fake-local", model="modelo-chat-1",
                created_at=datetime.now(timezone.utc) + timedelta(seconds=counter["n"]),
            )
            s.add(q)
            s.commit()
            s.refresh(q)
            return q

    return fake


def _add_campaign(env, cid="cmp-20261227-prio1", zone="zone-net", **extra) -> str:
    t0 = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)
    with Session(env.engine) as s:
        s.add(Campaign(
            id=cid, zone_id=zone, started_at=t0, ended_at=t0 + timedelta(minutes=5),
            event_count=50, status="new", severity="alta", **extra,
        ))
        s.commit()
    return cid


# --------------------------------------------------------------------------- /consultas (HTML)


def test_consultas_pagina_y_navegacion_por_rol(env):
    r = env.client.get("/consultas")
    assert r.status_code == 303 and r.headers["location"] == "/login"
    for username in ("admin", "analyst", "client"):
        env.login(username)
        r = env.client.get("/consultas")
        assert r.status_code == 200
        assert "Consultas IA" in r.text and "Preguntar a la IA" in r.text
        assert 'href="/consultas"' in r.text  # enlace en la navegación
        assert "Todavía no has hecho consultas" in r.text


def _job_from_location(loc: str) -> int:
    m = re.search(r"[?&]job=(\d+)", loc)
    assert m, loc
    return int(m.group(1))


def test_consultas_post_ok_encola_job_y_muestra_historial(env, monkeypatch):
    calls: list = []
    monkeypatch.setattr(ai_router, "ask_question", _fake_ask_ok(env, calls))
    env.login("analyst")
    r = env.client.post("/consultas", data={"question": "  ¿Qué dominio tiene más tráfico?  "})
    assert r.status_code == 303
    loc = r.headers["location"]
    assert loc.startswith("/consultas?") and "ok=queued" in loc and "job=" in loc
    job_id = _job_from_location(loc)

    r = env.client.get(loc)
    assert r.status_code == 200
    assert "Consulta en cola" in r.text
    assert 'id="ai-job"' in r.text and f'data-url="/api/ai/jobs/{job_id}"' in r.text
    assert "/static/ai_job.js" in r.text

    job = wait_job(env.client, job_id)
    assert job["status"] == "done" and job["kind"] == "ask"
    assert job["result"]["question"] == "¿Qué dominio tiene más tráfico?"
    assert len(calls) == 1
    assert calls[0]["question"] == "¿Qué dominio tiene más tráfico?"
    assert calls[0]["username"] == "analyst"
    assert set(calls[0]["zone_ids"]) == {env.zones["net"], env.zones["aie"]}  # solo su tenant
    assert calls[0]["days"] == 7

    r = env.client.get("/consultas")
    assert r.status_code == 200
    assert "¿Qué dominio tiene más tráfico?" in r.text
    assert "<h4>Respuesta</h4>" in r.text
    assert "<strong>alexmilla.net</strong>" in r.text  # Markdown seguro
    assert "fake-local/modelo-chat-1" in r.text
    assert "Historial (1)" in r.text

    # Aislamiento del historial: el cliente no ve la consulta del analista
    env.login("client")
    r = env.client.get("/consultas")
    assert r.status_code == 200 and "¿Qué dominio tiene más tráfico?" not in r.text
    assert "Todavía no has hecho consultas" in r.text
    # El cliente consulta con SUS zonas
    calls.clear()
    monkeypatch.setattr(ai_router, "ask_question", _fake_ask_ok(env, calls, answer="Solo **client.example**."))
    r = env.client.post("/consultas", data={"question": "¿Y mi dominio?"})
    assert r.status_code == 303
    job_id = _job_from_location(r.headers["location"])
    assert wait_job(env.client, job_id)["status"] == "done"
    assert calls[0]["zone_ids"] == [env.zones["cli"]]
    assert "Solo <strong>client.example</strong>." in env.client.get("/consultas").text


def test_consultas_validaciones_errores_y_permisos(env, monkeypatch):
    called = {"n": 0}

    def fake_ask(*args, **kwargs):
        called["n"] += 1
        raise AiError("Toda la cadena 'consulta_adhoc' falló. Último error: local:m -> HTTP 500")

    monkeypatch.setattr(ai_router, "ask_question", fake_ask)
    env.login("analyst")

    r = env.client.post("/consultas", data={"question": "   "})
    assert r.status_code == 400 and "Escribe una pregunta" in r.text
    r = env.client.post("/consultas", data={"question": "x" * (ai_router.MAX_QUESTION_LENGTH + 1)})
    assert r.status_code == 400 and "demasiado larga" in r.text
    assert called["n"] == 0  # no se encola nada si la pregunta no es válida

    env.ch_available = False
    r = env.client.post("/consultas", data={"question": "¿algo?"})
    assert r.status_code == 503 and "ClickHouse no disponible" in r.text
    assert called["n"] == 0
    env.ch_available = True

    # La cadena IA caída se refleja en el job (no en el POST)
    r = env.client.post("/consultas", data={"question": "¿algo?"})
    assert r.status_code == 303
    job_id = _job_from_location(r.headers["location"])
    job = wait_job(env.client, job_id)
    assert job["status"] == "failed"
    assert called["n"] == 1
    assert "HTTP 500" in (job["error"] or "") and "cadena" in (job["error"] or "")
    with Session(env.engine) as s:
        assert s.exec(select(AiQuery)).all() == []
    # El panel sigue en la página con el job fallido (el JS mostrará el error)
    r = env.client.get(f"/consultas?job={job_id}")
    assert r.status_code == 200 and f'data-url="/api/ai/jobs/{job_id}"' in r.text


# --------------------------------------------------------------------------- /api/ai/ask


def test_api_ai_ask_encola_job_validaciones_y_roles(env, monkeypatch):
    calls: list = []
    r = env.client.post("/api/ai/ask", json={"question": "¿algo?"})
    assert r.status_code == 401 and "detail" in r.json()

    monkeypatch.setattr(ai_router, "ask_question", _fake_ask_ok(env, calls))
    env.login("client")
    r = env.client.post("/api/ai/ask", json={"question": "¿Qué pasa en mi dominio?"})
    assert r.status_code == 202
    data = r.json()
    assert data["kind"] == "ask" and data["poll_url"] == f"/api/ai/jobs/{data['job_id']}"
    job = wait_job(env.client, data["job_id"])
    assert job["status"] == "done"
    res = job["result"]
    assert res["question"] == "¿Qué pasa en mi dominio?" and "alexmilla.net" in res["answer"]
    assert res["provider"] == "fake-local" and res["model"] == "modelo-chat-1"
    assert res["query_id"] and res["created_at"].endswith("Z")
    assert calls[-1]["zone_ids"] == [env.zones["cli"]] and calls[-1]["username"] == "client"

    r = env.client.post("/api/ai/ask", json={"question": "  "})
    assert r.status_code == 400 and "Escribe una pregunta" in r.json()["detail"]
    r = env.client.post("/api/ai/ask", json={"question": "x" * 1001})
    assert r.status_code == 400 and "demasiado larga" in r.json()["detail"]

    def failing(*args, **kwargs):
        raise AiError("proveedores caídos")

    monkeypatch.setattr(ai_router, "ask_question", failing)
    r = env.client.post("/api/ai/ask", json={"question": "¿algo?"})
    assert r.status_code == 202
    job = wait_job(env.client, r.json()["job_id"])
    assert job["status"] == "failed" and "proveedores caídos" in (job["error"] or "")

    env.ch_available = False
    r = env.client.post("/api/ai/ask", json={"question": "¿algo?"})
    assert r.status_code == 503 and "ClickHouse no disponible" in r.json()["detail"]
    env.ch_available = True

    # Origin ajeno: bloqueado por CSRF
    r = env.client.post("/api/ai/ask", json={"question": "x"}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403 and "CSRF" in r.json()["detail"]


# --------------------------------------------------------------------------- triaje visible en campañas


def test_campanas_muestran_prioridad_de_triaje(env):
    t0 = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)
    cid = _add_campaign(env, triage_priority=1, triage_one_liner="Urgente: fuerza bruta activa", triaged_at=t0)
    env.login("analyst")
    r = env.client.get("/campaigns")
    assert r.status_code == 200
    assert "prio-badge prio-1" in r.text and ">P1</span>" in r.text
    assert 'title="Urgente: fuerza bruta activa"' in r.text
    r = env.client.get(f"/campaigns/{cid}")
    assert r.status_code == 200
    assert "Triaje IA" in r.text and "Urgente: fuerza bruta activa" in r.text
    assert "prio-badge prio-1" in r.text


# --------------------------------------------------------------------------- informe con resumen IA por web


def test_informe_web_con_resumen_ia(env, monkeypatch):
    monkeypatch.setenv("SIEM_REPORTS_AI", "1")
    env.ch.report_rows = [
        ("FROM siem.daily_stats FINAL", [("zone-net", 1000, 20, 10, 50), ("zone-aie", 200, 5, 3, 8), ("zone-cli", 50, 1, 1, 2)]),
        ("GROUP BY zone_id, client_ip", [("zone-net", "1.2.3.4", 300)]),
        ("GROUP BY zone_id, asn", [("zone-net", 9009, "M247", 120)]),
        ("GROUP BY zone_id, path", [("zone-net", "/wp-login.php", 250)]),
    ]
    captured: dict = {}

    def fake_text(task, system, user, *, config=None, **kwargs):
        captured["task"] = task
        captured["input"] = user
        return {"provider": "orin", "model": "mini", "text": "- Semana tranquila en **general**."}

    monkeypatch.setattr(ai_router, "run_text_task", fake_text)
    env.login("admin")
    dates = {"start": (env.today - timedelta(days=6)).isoformat(), "end": env.today.isoformat()}
    r = env.client.post("/reports/generate", data=dates)
    assert r.status_code == 303
    assert captured["task"] == "resumen_informe"
    md_file = next(weekly.default_out_dir().glob("weekly-*.md"))
    md = md_file.read_text(encoding="utf-8")
    assert "## Resumen ejecutivo (IA)" in md
    assert "- Semana tranquila en **general**." in md
