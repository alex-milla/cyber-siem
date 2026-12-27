"""Tests web del sistema de actualizaciones (página admin, API de estado, peticiones)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from app import updater, version as version_mod
from app.routers import views
from tests.web_fakes import build_web_env

SOURCE_DIR = Path(__file__).resolve().parent.parent


@pytest.fixture
def env(tmp_path, monkeypatch):
    return build_web_env(tmp_path, monkeypatch)


def _upd_paths():
    return updater.updater_paths()


def _write_status(state="running", **extra):
    paths = _upd_paths()
    paths.updates_dir.mkdir(parents=True, exist_ok=True)
    status = {
        "state": state, "phase": "", "running": state == "running", "action": "update",
        "message": "probando", "error": None, "from_version": "0.0.0.3", "to_version": "0.0.0.4",
        "target": "v0.0.0.4", "backup_id": None, "requested_by": "admin",
        "started_at": "2026-12-27T10:00:00Z", "updated_at": "2026-12-27T10:00:00Z", "finished_at": None,
    }
    status.update(extra)
    updater._write_json_atomic(paths.status_file, status)
    return paths


def test_pagina_updates_solo_admin_y_version_visible(env):
    env.login("admin")
    r = env.client.get("/admin/updates")
    assert r.status_code == 200
    assert "Actualizaciones" in r.text
    assert version_mod.current_version() in r.text  # versión instalada (VERSION)
    assert "siem-update.service" in r.text
    assert "Buscar actualizaciones" in r.text
    assert "Todavía no hay copias de seguridad" in r.text
    assert 'href="/admin/updates"' in r.text  # enlace en la navegación
    assert 'id="update-status"' in r.text and 'data-running="0"' in r.text
    # Sin release conocida no se llama a la red
    assert "Todavía no se ha comprobado" in r.text

    r = env.client.get("/admin/updates/status")
    assert r.status_code == 200
    data = r.json()
    assert data["running"] is False and data["status"]["state"] == "idle"
    assert data["version"] == version_mod.current_version()

    for username in ("analyst", "client"):
        env.login(username)
        assert env.client.get("/admin/updates").status_code == 403
        assert env.client.get("/admin/updates/status").status_code == 403
        assert env.client.post("/admin/updates/apply", data={"tag": "v9.9.9.9"}).status_code == 403
        assert env.client.post("/admin/updates/check").status_code == 403
        assert env.client.post("/admin/updates/restore", data={"backup_id": "x"}).status_code == 403
        r = env.client.get("/")
        assert 'href="/admin/updates"' not in r.text


def test_check_actualizaciones_usa_cache_y_muestra_release(env, monkeypatch):
    release = {
        "tag": "v9.9.9.9", "version": "9.9.9.9", "name": "Súper release",
        "body": "## Novedades\nEsto es **importante**.",
        "html_url": "https://github.com/alex-milla/cyber-siem/releases/tag/v9.9.9.9",
        "published_at": "2026-12-27T10:00:00Z",
        "tarball_url": "https://github.com/alex-milla/cyber-siem/archive/refs/tags/v9.9.9.9.tar.gz",
        "fetched_at": "2026-12-27T10:00:00Z",
        "cached": False,
    }
    calls = []

    def fake_fetch(*, base_dir=None, force=False, **kwargs):
        calls.append(force)
        paths = updater.updater_paths(base_dir)
        updater._write_json_atomic(paths.release_cache_file, release)
        return release

    monkeypatch.setattr(updater, "fetch_latest_release", fake_fetch)
    env.login("admin")
    r = env.client.post("/admin/updates/check")
    assert r.status_code == 303 and r.headers["location"] == "/admin/updates?ok=checked"
    assert calls == [True]

    r = env.client.get("/admin/updates?ok=checked")
    assert r.status_code == 200
    assert "Comprobación de actualizaciones realizada" in r.text
    assert "v9.9.9.9" in r.text and "Hay una versión nueva" in r.text
    assert "<strong>importante</strong>" in r.text  # notas en Markdown seguro
    assert '<input type="hidden" name="tag" value="v9.9.9.9">' in r.text
    assert "Actualizar a v9.9.9.9" in r.text
    assert "Notas completas" in r.text

    # Si GitHub falla, error visible sin romper la página
    def failing_fetch(*args, **kwargs):
        raise RuntimeError("sin red")

    monkeypatch.setattr(updater, "fetch_latest_release", failing_fetch)
    r = env.client.post("/admin/updates/check")
    assert r.status_code == 502 and "No se pudo consultar GitHub" in r.text and "sin red" in r.text


def test_release_al_dia(env):
    paths = _upd_paths()
    paths.updates_dir.mkdir(parents=True, exist_ok=True)
    updater._write_json_atomic(paths.release_cache_file, {
        "tag": "v0.0.0.1", "version": "0.0.0.1", "name": "v0.0.0.1", "body": "",
        "html_url": "", "published_at": "2026-12-01T00:00:00Z", "fetched_at": "2026-12-01T00:00:00Z",
    })
    env.login("admin")
    r = env.client.get("/admin/updates")
    assert r.status_code == 200
    assert "Estás en la última versión publicada" in r.text
    assert "Actualizar a" not in r.text


def test_apply_crea_peticion_y_lanza_servicio(env, monkeypatch):
    launched = []
    monkeypatch.setattr(views, "_launch_update_unit", lambda: (launched.append(1) or (True, "")))
    env.login("admin")

    r = env.client.post("/admin/updates/apply", data={"tag": "v9.9.9.9"})
    assert r.status_code == 303 and r.headers["location"] == "/admin/updates?ok=requested"
    assert launched == [1]
    paths = _upd_paths()
    req = json.loads(paths.request_file.read_text(encoding="utf-8"))
    assert req["action"] == "update" and req["tag"] == "v9.9.9.9" and req["requested_by"] == "admin"
    assert req["requested_at"]

    # Tag inválido, versión no más nueva y fallo al lanzar systemd
    assert env.client.post("/admin/updates/apply", data={"tag": "main"}).status_code == 400
    r = env.client.post("/admin/updates/apply", data={"tag": "v0.0.0.1"})
    assert r.status_code == 400 and "no es más nueva" in r.text

    paths.request_file.unlink()
    monkeypatch.setattr(views, "_launch_update_unit", lambda: (False, "systemctl: fallo"))
    r = env.client.post("/admin/updates/apply", data={"tag": "v9.9.9.9"})
    assert r.status_code == 503 and "No se pudo arrancar siem-update.service" in r.text
    assert not paths.request_file.exists()  # no queda una petición huérfana


def test_apply_y_restore_bloqueados_si_hay_otra_en_curso(env, monkeypatch):
    paths = _write_status(state="running", running=True, phase="validating", message="Validando…")
    with paths.lock_file.open("w", encoding="utf-8") as fh:
        fh.write(f"{os.getpid()}\n")
    try:
        env.login("admin")
        monkeypatch.setattr(views, "_launch_update_unit", lambda: (True, ""))
        r = env.client.post("/admin/updates/apply", data={"tag": "v9.9.9.9"})
        assert r.status_code == 409 and "en curso" in r.text
        r = env.client.post("/admin/updates/restore", data={"backup_id": "x", "restore_db": "1"})
        assert r.status_code == 409
        assert not paths.request_file.exists()

        # La página muestra el estado en curso y el JS se activa
        r = env.client.get("/admin/updates")
        assert r.status_code == 200
        assert 'data-running="1"' in r.text
        assert "Validando el código nuevo" in r.text
        assert "En curso" in r.text
        data = env.client.get("/admin/updates/status").json()
        assert data["running"] is True and data["status"]["phase"] == "validating"
    finally:
        updater.release_lock(paths)


def test_restore_lista_backups_y_crea_peticion(env, monkeypatch):
    paths = _upd_paths()
    paths.base_dir.mkdir(parents=True, exist_ok=True)
    db = Path(os.environ["SQLITE_PATH"])
    with_db = updater.create_backup(paths, db, reason="pre-update", version="0.0.0.2", to_version="0.0.0.3")
    no_db = updater.create_backup(paths, db, reason="manual", version="0.0.0.1", include_db=False)

    monkeypatch.setattr(views, "_launch_update_unit", lambda: (True, ""))
    env.login("admin")
    r = env.client.get("/admin/updates")
    assert r.status_code == 200
    assert with_db["id"] in r.text and no_db["id"] in r.text
    assert "Restaurar código + BD" in r.text and "Restaurar código" in r.text
    assert "Copias de seguridad (2)" in r.text

    r = env.client.post("/admin/updates/restore", data={"backup_id": with_db["id"], "restore_db": "1"})
    assert r.status_code == 303 and r.headers["location"] == "/admin/updates?ok=restore"
    req = json.loads(paths.request_file.read_text(encoding="utf-8"))
    assert req["action"] == "restore" and req["backup_id"] == with_db["id"] and req["restore_db"] is True

    # Solo código: restore_db vacío
    paths.request_file.unlink()
    r = env.client.post("/admin/updates/restore", data={"backup_id": with_db["id"], "restore_db": ""})
    assert r.status_code == 303
    req = json.loads(paths.request_file.read_text(encoding="utf-8"))
    assert req["restore_db"] is False

    # Backup inexistente / sin BD
    r = env.client.post("/admin/updates/restore", data={"backup_id": "no-existe", "restore_db": "1"})
    assert r.status_code == 400 and "Backup no encontrado" in r.text
    r = env.client.post("/admin/updates/restore", data={"backup_id": no_db["id"], "restore_db": "1"})
    assert r.status_code == 400 and "no incluye base de datos" in r.text


def test_pagina_updates_muestra_historial_y_log(env):
    paths = _upd_paths()
    paths.updates_dir.mkdir(parents=True, exist_ok=True)
    paths.log_file.write_text("linea 1\nlinea 2\n", encoding="utf-8")
    with paths.history_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({
            "finished_at": "2026-12-27T10:00:00Z", "action": "update",
            "from_version": "0.0.0.2", "to_version": "0.0.0.3", "state": "success",
            "backup_id": "b1", "message": "Actualizado de 0.0.0.2 a 0.0.0.3 (backup b1).", "error": None,
        }) + "\n")
    updater._write_json_atomic(paths.status_file, {
        "state": "success", "phase": "done", "running": False, "action": "update",
        "message": "Actualizado de 0.0.0.2 a 0.0.0.3 (backup b1).", "error": None,
        "from_version": "0.0.0.2", "to_version": "0.0.0.3", "target": "v0.0.0.3",
        "backup_id": "b1", "requested_by": "admin",
        "started_at": "2026-12-27T09:59:50Z", "finished_at": "2026-12-27T10:00:00Z",
    })
    env.login("admin")
    r = env.client.get("/admin/updates")
    assert r.status_code == 200
    assert "Completada" in r.text and "Actualizado de 0.0.0.2 a 0.0.0.3" in r.text
    assert "Historial reciente" in r.text and "linea 2" in r.text
    assert 'data-running="0"' in r.text


def test_selfcheck_pasa_contra_bd_temporal(tmp_path):
    db = tmp_path / "selfcheck.db"
    env_vars = dict(os.environ)
    env_vars.update({
        "SQLITE_PATH": str(db),
        "SIEM_ENV_FILE": str(tmp_path / "no-existe.env"),
        "APP_SECRET_KEY": "selfcheck-test-secret",
        "CH_HOST": "127.0.0.1",
        "CH_PORT": "1",  # fuerza ClickHouse no disponible (rápido)
    })
    res = subprocess.run(
        [sys.executable, "-m", "app.selfcheck", "--db", str(db), "--json"],
        cwd=str(SOURCE_DIR),
        env=env_vars,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    data = None
    for line in reversed(res.stdout.splitlines()):
        try:
            data = json.loads(line)
            break
        except ValueError:
            continue
    assert data is not None and data["ok"] is True
    names = [s["name"] for s in data["steps"]]
    for required in ("GET /healthz", "POST /login", "GET /events", "GET /admin/updates", "GET /static/style.css"):
        assert required in names
    assert all(s["ok"] for s in data["steps"])
    # El selfcheck nunca usa la BD real del proyecto
    assert db.is_file()
