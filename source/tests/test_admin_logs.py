"""Tests de Admin → Logs: registro de accesos, errores 500, filtros y retención."""
from __future__ import annotations

import json
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fastapi import Depends
from sqlmodel import Session, select

from app import access_logs
from app.models import AccessLog, AppError, LlmCallLog, LlmJob
from app.timeutils import utcnow
from tests.web_fakes import build_web_env, wait_job


@pytest.fixture
def env(tmp_path, monkeypatch):
    return build_web_env(tmp_path, monkeypatch)


def test_middleware_registra_accesos_y_excluye_estaticos_y_healthz(env):
    env.login("admin")
    assert env.client.get("/").status_code == 200
    assert env.client.get("/static/style.css").status_code == 200
    assert env.client.get("/healthz").status_code == 200
    assert env.client.get("/no-existe-xyz").status_code == 404
    with Session(env.engine) as s:
        rows = list(s.exec(select(AccessLog).order_by(AccessLog.id)).all())
        by_path = {r.path: r for r in rows}
        assert "/" in by_path and by_path["/"].status_code == 200
        assert by_path["/"].method == "GET" and by_path["/"].username == "admin"
        assert by_path["/"].role == "admin" and by_path["/"].duration_ms >= 0
        assert by_path["/"].client_ip
        assert "/static/style.css" not in by_path and "/healthz" not in by_path
        assert "/no-existe-xyz" in by_path and by_path["/no-existe-xyz"].status_code == 404
        # El login POST queda registrado (usuario anónimo en ese momento)
        login_rows = [r for r in rows if r.path == "/login" and r.method == "POST"]
        assert login_rows and login_rows[-1].status_code == 303
        # Las rutas estáticas nunca se registran
        assert not any(r.path.startswith("/static") or r.path == "/healthz" for r in rows)


def test_error_500_se_registra_en_app_error_y_access_log(env):
    from app.auth import current_user

    @env.app.get("/_boom_test")
    def boom(user=Depends(current_user)):
        raise RuntimeError("fallo de prueba 500")

    env.login("admin")
    r = env.client.get("/_boom_test")
    assert r.status_code == 500 and "Error interno" in r.text
    with Session(env.engine) as s:
        errs = list(s.exec(select(AppError).where(AppError.path == "/_boom_test")).all())
        assert len(errs) == 1
        e = errs[0]
        assert e.status_code == 500 and e.username == "admin" and e.method == "GET"
        assert "RuntimeError: fallo de prueba 500" in e.message
        assert "RuntimeError" in e.traceback and "in boom" in e.traceback
        acc = s.exec(select(AccessLog).where(AccessLog.path == "/_boom_test")).first()
        assert acc is not None and acc.status_code == 500 and acc.username == "admin"


def test_error_500_en_api_devuelve_json_y_se_registra(env):
    @env.app.get("/api/_boom_test")
    def boom_api():
        raise RuntimeError("boom api")

    env.login("analyst")
    r = env.client.get("/api/_boom_test")
    assert r.status_code == 500 and r.json() == {"detail": "Error interno"}
    with Session(env.engine) as s:
        e = s.exec(select(AppError).where(AppError.path == "/api/_boom_test")).first()
        assert e is not None and "boom api" in e.message


def test_logs_page_solo_admin_tabs_filtros_y_datos(env):
    now = utcnow()
    with Session(env.engine) as s:
        s.add_all([
            AccessLog(created_at=now, method="GET", path="/campaigns/cmp-1", status_code=200, duration_ms=12,
                      username="admin", role="admin", client_ip="10.0.0.5", user_agent="Mozilla"),
            AccessLog(created_at=now, method="GET", path="/campaigns/no-existe", status_code=404, duration_ms=5,
                      username="admin", role="admin", client_ip="10.0.0.5", user_agent="Mozilla"),
            AccessLog(created_at=now, method="POST", path="/iocs", status_code=403, duration_ms=3,
                      username="analyst", role="analyst", client_ip="10.0.0.6", user_agent="curl"),
            AccessLog(created_at=now - timedelta(days=20), method="GET", path="/events", status_code=200, duration_ms=9,
                      username="analyst", role="analyst", client_ip="10.0.0.6", user_agent="curl"),
        ])
        s.add(AppError(created_at=now, level="error", method="GET", path="/_boom", status_code=500,
                       username="admin", client_ip="10.0.0.5", message="RuntimeError: fallo grave",
                       traceback="Traceback (most recent call last):\n  ... RuntimeError: fallo grave",
                       context_json=json.dumps({"extra": 1})))
        s.add(LlmJob(kind="analyze_campaign", status="failed", phase="failed", progress=80,
                     target=env.campaigns["net"], error="AiError: cadena falló (JSON)",
                     result_json=json.dumps({"warnings": ["Extractor: falló"], "extractor_status": "error",
                                             "osint_status": "skipped"}),
                     requested_by=env.users["analyst"], requested_username="analyst",
                     created_at=now, finished_at=now + timedelta(seconds=2)))
        s.add(LlmCallLog(task="analisis_profundo", profile="RX580", provider="custom",
                         model="unsloth/Qwen3.5-9B-GGUF", ms=1200, prompt_tokens_est=500, max_tokens=512,
                         repair_attempts=1, ok=False, error="ValueError: el JSON de la respuesta no es un objeto",
                         created_at=now))
        s.commit()

    # Solo admin
    env.login("analyst")
    assert env.client.get("/admin/logs").status_code == 403
    env.login("client")
    assert env.client.get("/admin/logs").status_code == 403

    env.login("admin")
    r = env.client.get("/admin/logs")
    assert r.status_code == 200
    html = r.text
    assert "Logs" in html and 'href="/admin/logs"' in html
    for label in ("Accesos", "Errores de la aplicación", "Trabajos IA fallidos", "Llamadas IA fallidas"):
        assert label in html
    # Resumen 24h
    assert "Peticiones 24 h" in html and "Errores 4xx 24 h" in html and "Errores 5xx 24 h" in html
    assert "Trabajos IA fallidos 24 h" in html and "Llamadas IA fallidas 24 h" in html
    # Pestaña accesos: muestra accesos recientes con usuario y estado
    assert "/campaigns/cmp-1" in html and "/iocs" in html and "10.0.0.5" in html
    # Filtro 4xx + usuario + ruta
    r = env.client.get("/admin/logs?tab=access&range_days=7&status_class=4&user=admin&q=/campaigns")
    assert r.status_code == 200 and 'title="/campaigns/no-existe"' in r.text
    assert 'title="/campaigns/cmp-1"' not in r.text and 'title="/iocs"' not in r.text
    # Rango 30 días incluye el acceso de hace 20 días
    r = env.client.get("/admin/logs?tab=access&range_days=30&q=/events")
    assert 'title="/events"' in r.text
    r = env.client.get("/admin/logs?tab=access&range_days=7&q=/events")
    assert "Sin accesos registrados" in r.text

    # Errores aplicación (5xx)
    r = env.client.get("/admin/logs?tab=errors")
    assert r.status_code == 200
    assert "/_boom" in r.text and "RuntimeError: fallo grave" in r.text
    assert "Traceback (most recent call last)" in r.text and "Ver traceback / contexto" in r.text
    assert "Los errores 4xx" in r.text and "/campaigns/no-existe" not in r.text

    # Trabajos IA fallidos
    r = env.client.get("/admin/logs?tab=ai_jobs&kind=analyze_campaign")
    assert r.status_code == 200
    assert "AiError: cadena falló (JSON)" in r.text and "Extractor: falló" in r.text
    assert f'href="/campaigns/{env.campaigns["net"]}"' in r.text and "analyst" in r.text
    r = env.client.get("/admin/logs?tab=ai_jobs&kind=ask")
    assert "Sin trabajos IA fallidos" in r.text

    # Llamadas IA fallidas
    r = env.client.get("/admin/logs?tab=ai_calls&task=analisis_profundo&profile=RX580")
    assert r.status_code == 200
    assert "ValueError: el JSON de la respuesta no es un objeto" in r.text
    assert "unsloth/Qwen3.5-9B-GGUF" in r.text and "1200" in r.text
    r = env.client.get("/admin/logs?tab=ai_calls&task=no-existe")
    assert "Sin llamadas IA fallidas" in r.text


def test_registro_logs_nunca_rompe_la_peticion(monkeypatch):
    import app.db as app_db

    def broken(*args, **kwargs):
        raise RuntimeError("BD caída")

    monkeypatch.setattr(app_db, "get_sqlite_session", broken)
    req = SimpleNamespace(
        url=SimpleNamespace(path="/events"), method="GET", headers={},
        client=SimpleNamespace(host="1.2.3.4"), state=SimpleNamespace(user_id=1, username="ana", role="analyst"),
    )
    access_logs.record_access(req, status_code=200, duration_ms=5)
    access_logs.record_app_error(req, status_code=500, message="x", traceback_text="tb")


def test_poda_retencion_de_logs(env):
    now = utcnow()
    with Session(env.engine) as s:
        s.add_all([
            AccessLog(created_at=now - timedelta(days=40), method="GET", path="/viejo", status_code=200),
            AccessLog(created_at=now - timedelta(days=2), method="GET", path="/reciente", status_code=200),
            AppError(created_at=now - timedelta(days=100), method="GET", path="/viejo", status_code=500, message="old"),
            AppError(created_at=now - timedelta(days=10), method="GET", path="/reciente", status_code=500, message="new"),
        ])
        s.commit()
        res = access_logs.prune_old_logs(s, now=now)
        assert res["access_deleted"] == 1 and res["errors_deleted"] == 1
        assert [a.path for a in s.exec(select(AccessLog)).all()] == ["/reciente"]
        assert [e.path for e in s.exec(select(AppError)).all()] == ["/reciente"]
