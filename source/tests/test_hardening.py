"""Tests de hardening (fase 6): secreto mínimo, CSRF por Origin, cabeceras, throttle de login,
copia diaria de SQLite y unidades systemd."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app import backup as app_backup
from app.main import MIN_SECRET_LENGTH, create_app
from app.routers import views
from tests.web_fakes import PASSWORD, build_web_env

SOURCE_DIR = Path(__file__).resolve().parent.parent


@pytest.fixture
def env(tmp_path, monkeypatch):
    env = build_web_env(tmp_path, monkeypatch)
    views.reset_login_throttle()
    yield env
    views.reset_login_throttle()


# --------------------------------------------------------------------------- secreto / cabeceras / CSRF


def test_app_exige_app_secret_key_larga(monkeypatch):
    monkeypatch.delenv("APP_SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError, match="no configurado"):
        create_app(secret_key=None, init_database=False)
    with pytest.raises(RuntimeError, match="no configurado"):
        create_app(secret_key="change_me", init_database=False)
    with pytest.raises(RuntimeError, match="demasiado corta"):
        create_app(secret_key="corta", init_database=False)
    with pytest.raises(RuntimeError, match=str(MIN_SECRET_LENGTH)):
        create_app(secret_key="x" * (MIN_SECRET_LENGTH - 1), init_database=False)
    app = create_app(secret_key="x" * MIN_SECRET_LENGTH, init_database=False)
    assert app is not None


def test_cabeceras_seguridad_cache_y_csrf_por_origen(env):
    r = env.client.get("/login")
    assert r.headers["cache-control"] == "no-store"
    assert "camera=()" in r.headers["permissions-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    r = env.client.get("/static/style.css")
    assert r.status_code == 200
    assert r.headers.get("cache-control") != "no-store"

    creds = {"username": "admin", "password": PASSWORD}
    # POST cross-origin (Origin ajeno) -> 403 sin tocar la sesión
    r = env.client.post("/login", data=creds, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403 and "CSRF" in r.text and "text/html" not in r.headers["content-type"]
    assert env.client.post("/login", data=creds, headers={"Origin": "null"}).status_code == 403
    assert env.client.post("/login", data=creds, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    # Mismo origen: permitido
    r = env.client.post(
        "/login", data=creds, headers={"Origin": "http://testserver", "Sec-Fetch-Site": "same-origin"}
    )
    assert r.status_code == 303

    # API con Origin ajeno -> 403 JSON (protección CSRF también en /api)
    r = env.client.post("/api/ai/campaigns/x/analyze", headers={"Origin": "https://evil.example"})
    assert r.status_code == 403 and "detail" in r.json() and "CSRF" in r.json()["detail"]
    # GET con Origin ajeno no se bloquea (no modifica estado)
    assert env.client.get("/reports/files/no-existe.md", headers={"Origin": "https://evil.example"}).status_code == 404


def test_throttle_de_login_por_ip_y_usuario(env):
    for _ in range(views.LOGIN_MAX_FAILURES):
        r = env.client.post("/login", data={"username": "admin", "password": "mala"})
        assert r.status_code == 401
    # Bloqueado aunque la contraseña sea correcta
    r = env.client.post("/login", data={"username": "admin", "password": PASSWORD})
    assert r.status_code == 429
    assert "Demasiados intentos fallidos" in r.text
    # Otro usuario desde la misma IP no está bloqueado
    r = env.client.post("/login", data={"username": "analyst", "password": PASSWORD})
    assert r.status_code == 303
    # Tras limpiar el contador, admin entra con normalidad
    views.reset_login_throttle()
    env.login("admin")
    assert env.client.get("/").status_code == 200


# --------------------------------------------------------------------------- backup diario de SQLite


def _make_live_db(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, v TEXT)")
    conn.executemany("INSERT INTO items (v) VALUES (?)", [("a",), ("b",), ("c",)])
    conn.commit()
    return conn


def test_backup_sqlite_copia_consistente_y_retencion(tmp_path):
    db = tmp_path / "siem.db"
    live = _make_live_db(db)  # conexión viva con WAL: la copia debe ser consistente
    out = tmp_path / "dumps"
    try:
        t0 = datetime(2026, 12, 27, 3, 30, 0, tzinfo=timezone.utc)
        res = app_backup.create_backup(db, out, now=t0)
        assert res["name"] == "siem-20261227-033000.db"
        assert Path(res["path"]).parent == out and Path(res["path"]).is_file()
        assert res["bytes"] > 0 and res["tables"] >= 1 and res["removed"] == [] and res["created_at"].endswith("Z")
        # La copia contiene los datos commiteados y pasa integrity_check
        dst = sqlite3.connect(res["path"])
        try:
            assert dst.execute("SELECT count(*) FROM items").fetchone()[0] == 3
            assert dst.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        finally:
            dst.close()
        # Mismo timestamp: no pisa la anterior, añade sufijo
        res2 = app_backup.create_backup(db, out, now=t0)
        assert res2["name"] == "siem-20261227-033000-2.db"

        # Datos nuevos en la BD viva entran en la siguiente copia
        live.execute("INSERT INTO items (v) VALUES ('d')")
        live.commit()
        res3 = app_backup.create_backup(db, out, now=datetime(2026, 12, 27, 4, 0, tzinfo=timezone.utc), keep=2)
        dst = sqlite3.connect(res3["path"])
        try:
            assert dst.execute("SELECT count(*) FROM items").fetchone()[0] == 4
        finally:
            dst.close()
        assert len(app_backup.list_backups(out)) == 2

        # Retención: se conservan las `keep` más recientes
        for minute in (10, 11, 12):
            app_backup.create_backup(db, out, now=datetime(2026, 12, 27, 5, minute, tzinfo=timezone.utc), keep=3)
        names = [p.name for p in app_backup.list_backups(out)]
        assert names == [
            "siem-20261227-051200.db", "siem-20261227-051100.db", "siem-20261227-051000.db",
        ]
        # Sin restos .tmp
        assert not list(out.glob("*.tmp"))
        # BD inexistente -> error claro
        with pytest.raises(FileNotFoundError):
            app_backup.create_backup(tmp_path / "no-existe.db", out)
    finally:
        live.close()


def test_backup_cli(tmp_path):
    db = tmp_path / "cli.db"
    conn = sqlite3.connect(str(db))
    conn.execute("CREATE TABLE t (x INTEGER)")
    conn.execute("INSERT INTO t VALUES (1)")
    conn.commit()
    conn.close()
    out = tmp_path / "dumps"
    env_vars = dict(os.environ)
    env_vars.update({
        "SQLITE_PATH": str(db),
        "SQLITE_BACKUP_DIR": str(out),
        "SQLITE_BACKUP_KEEP": "3",
        "SIEM_ENV_FILE": str(tmp_path / "no-existe.env"),
    })
    res = subprocess.run(
        [sys.executable, "-m", "app.backup"],
        cwd=str(SOURCE_DIR), env=env_vars, capture_output=True, text=True, timeout=60,
    )
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout.strip().splitlines()[-1])
    assert Path(data["path"]).is_file() and Path(data["path"]).parent == out
    assert data["tables"] >= 1
    help_res = subprocess.run([sys.executable, "-m", "app.backup", "--help"], cwd=str(SOURCE_DIR),
                              capture_output=True, text=True, timeout=60)
    assert help_res.returncode == 0 and "--keep" in help_res.stdout


# --------------------------------------------------------------------------- unidades systemd


def test_unidades_systemd_endurecidas():
    deploy = SOURCE_DIR / "deploy"
    services = sorted(deploy.glob("*.service"))
    names = {p.name for p in services}
    assert {
        "siem-web.service", "siem-poller.service", "siem-detect.service", "siem-triage.service",
        "siem-report.service", "siem-update.service", "siem-backup.service",
    } <= names
    timers = {p.name for p in deploy.glob("*.timer")}
    assert {"siem-poller.timer", "siem-detect.timer", "siem-triage.timer", "siem-report.timer", "siem-backup.timer"} <= timers
    triage_service = (deploy / "siem-triage.service").read_text(encoding="utf-8")
    assert "-m ai.router --triage --save" in triage_service
    for p in services:
        text = p.read_text(encoding="utf-8")
        assert "UMask=0077" in text, p.name
        assert "__APP_DIR__" in text, p.name
    web = (deploy / "siem-web.service").read_text(encoding="utf-8")
    assert "Environment=WEB_HOST=0.0.0.0" in web and "Environment=WEB_PORT=8000" in web
    assert "--host ${WEB_HOST} --port ${WEB_PORT}" in web
    # Los .timer son persistentes y no llevan CRLF
    for name in timers:
        text = (deploy / name).read_text(encoding="utf-8")
        assert "Persistent=true" in text, name
    for p in list(services) + [deploy / n for n in timers]:
        assert b"\r\n" not in p.read_bytes(), p.name
