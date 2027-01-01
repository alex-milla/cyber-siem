"""Tests del actualizador (backup, validación, swap, rollback y restauración)."""
from __future__ import annotations

import io
import os
import shutil
import sqlite3
import subprocess
import tarfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine

from app import migrations, updater
from app.version import current_version, is_newer, normalize_version, version_tag
from app import version as version_mod


# --------------------------------------------------------------------------- fixtures


def make_fake_app(root: Path, version: str = "0.0.0.1", *, main_text: str | None = None,
                  config_text: str = "general:\n  retention_raw_days: 90\ntenancy:\n  default_tenant: mio\n",
                  requirements: str = "fastapi>=0.115\n",
                  availability_text: str | None = None) -> Path:
    (root / "app").mkdir(parents=True, exist_ok=True)
    (root / "app" / "__init__.py").write_text("")
    (root / "app" / "main.py").write_text(main_text if main_text is not None else f"# main {version}\n")
    (root / "ingest").mkdir(exist_ok=True)
    (root / "ingest" / "__init__.py").write_text("")
    (root / "deploy").mkdir(exist_ok=True)
    (root / "deploy" / "siem-web.service").write_text(
        "[Service]\nWorkingDirectory=__APP_DIR__\nExecStart=__APP_DIR__/venv/bin/python\n"
    )
    (root / "deploy" / "siem-update.service").write_text(
        "[Service]\nWorkingDirectory=__APP_DIR__\nExecStart=__APP_DIR__/venv/bin/python -m app.updater\n"
    )
    (root / "deploy" / "siem-poller.timer").write_text(
        "[Timer]\nOnCalendar=*-*-* *:00:00\nUnit=siem-poller.service\n"
    )
    (root / "config").mkdir(exist_ok=True)
    (root / "config" / "config.yaml").write_text(config_text)
    if availability_text is not None:
        (root / "config" / "field_availability.yaml").write_text(availability_text)
    (root / "sql").mkdir(exist_ok=True)
    (root / "sql" / "init_clickhouse.sql").write_text("-- sql\n")
    (root / "VERSION").write_text(version + "\n")
    (root / "requirements.txt").write_text(requirements)
    (root / ".env").write_text("CF_API_TOKEN=secreto-no-tocar\nAPP_SECRET_KEY=x\n")
    (root / "install.sh").write_text("#!/bin/sh\n")
    (root / "config_loader.py").write_text("# loader\n")
    (root / "venv" / "bin").mkdir(parents=True, exist_ok=True)
    (root / "venv" / "bin" / "python").write_text("#!/bin/sh\n")
    (root / "venv" / "bin" / "pip").write_text("#!/bin/sh\n")
    return root


def make_release_tar(tar_path: Path, version: str = "0.0.0.2", **kwargs) -> Path:
    """Crea un tar.gz con la estructura de GitHub: <repo>-<tag>/source/..."""
    tmp = tar_path.parent / f"release-src-{version}"
    if tmp.exists():
        shutil.rmtree(tmp)
    src = tmp / f"cyber-siem-v{version}" / "source"
    make_fake_app(src, version, **kwargs)
    # El release no debe traer .env ni venv
    (src / ".env").unlink()
    shutil.rmtree(src / "venv")
    with tarfile.open(tar_path, "w:gz") as tf:
        tf.add(tmp / f"cyber-siem-v{version}", arcname=f"cyber-siem-v{version}")
    shutil.rmtree(tmp)
    return tar_path


def make_db(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT, v TEXT)")
        conn.execute("DELETE FROM meta")
        conn.execute("INSERT INTO meta VALUES ('version', 'v1')")
        conn.commit()
    finally:
        conn.close()
    return path


def db_value(path: Path) -> str:
    conn = sqlite3.connect(str(path))
    try:
        return conn.execute("SELECT v FROM meta WHERE k='version'").fetchone()[0]
    finally:
        conn.close()


class FakeRunner:
    """Simula subprocess.run para pip/compileall/selfcheck/migrations/systemctl."""

    def __init__(self, handler=None):
        self.calls: list[tuple[list[str], str | None]] = []
        self.handler = handler

    def __call__(self, cmd, timeout=600, cwd=None, env=None):
        self.calls.append((list(cmd), cwd))
        if self.handler is not None:
            res = self.handler(cmd, cwd, env)
            if res is not None:
                return res
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def commands(self) -> list[str]:
        return [" ".join(c) for c, _ in self.calls]


@pytest.fixture
def app_dir(tmp_path: Path) -> Path:
    root = make_fake_app(tmp_path / "app")
    make_db(root / "data" / "siem.db")
    return root


def make_updater(root: Path, tmp_path: Path, runner: FakeRunner | None = None, **kwargs) -> updater.Updater:
    runner = runner or FakeRunner()
    u = updater.Updater(
        root,
        systemd_dir=tmp_path / "systemd",
        runner=runner,
        sleep_fn=lambda _s: None,
        health_attempts=1,
        health_interval=0,
        **kwargs,
    )
    u.health_ok = lambda: True
    return u


def patch_download(monkeypatch, tar_path: Path, calls: list | None = None) -> None:
    def fake_download(url: str, dest: Path, *, token=None, **kwargs):
        if calls is not None:
            calls.append(url)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(tar_path, dest)
        return dest

    monkeypatch.setattr(updater, "download_tarball", fake_download)


# --------------------------------------------------------------------------- versión / tar / migraciones


def test_version_helpers():
    assert normalize_version("v0.0.0.3") == "0.0.0.3"
    assert normalize_version("main") == ""
    assert version_tag("0.0.0.3") == "v0.0.0.3"
    assert is_newer("0.0.0.10", "0.0.0.9") is True
    assert is_newer("v0.0.0.4", "0.0.0.3") is True
    assert is_newer("0.0.0.3", "0.0.0.3") is False
    assert is_newer("0.0.0.2", "0.0.0.3") is False
    assert is_newer("", "0.0.0.3") is False
    assert current_version(Path("C:/no-existe-xyz")) == "desconocida"


def test_safe_extract_tar_rechaza_traversal_enlaces_y_tamanos(tmp_path):
    def tar_with(name: str, *, kind=tarfile.REGTYPE, linkname: str = "") -> Path:
        path = tmp_path / "bad.tar.gz"
        with tarfile.open(path, "w:gz") as tf:
            info = tarfile.TarInfo(name)
            info.type = kind
            if linkname:
                info.linkname = linkname
            data = b"hola" if kind == tarfile.REGTYPE else b""
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        return path

    with pytest.raises(ValueError, match="no segura"):
        updater.safe_extract_tar(tar_with("../evil.txt"), tmp_path / "out1")
    with pytest.raises(ValueError, match="no segura"):
        updater.safe_extract_tar(tar_with("/etc/passwd"), tmp_path / "out2")
    with pytest.raises(ValueError, match="no permitido"):
        updater.safe_extract_tar(tar_with("link", kind=tarfile.SYMTYPE, linkname="/etc/passwd"), tmp_path / "out3")
    with pytest.raises(ValueError, match="demasiado grande"):
        updater.safe_extract_tar(tar_with("a.txt"), tmp_path / "out4", max_bytes=2)
    # Un tar válido se extrae
    ok = tmp_path / "ok.tar.gz"
    with tarfile.open(ok, "w:gz") as tf:
        info = tarfile.TarInfo("dir/a.txt")
        data = b"contenido"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    dest = updater.safe_extract_tar(ok, tmp_path / "out5")
    assert (dest / "dir" / "a.txt").read_text() == "contenido"


def test_migraciones_aplican_una_sola_vez_y_por_orden(tmp_path):
    engine = create_engine(f"sqlite:///{(tmp_path / 'm.db').as_posix()}")
    calls: list[int] = []

    def m1(conn):
        calls.append(1)
        conn.exec_driver_sql("CREATE TABLE t1 (id INTEGER)")

    def m2(conn):
        calls.append(2)
        conn.exec_driver_sql("ALTER TABLE t1 ADD COLUMN name TEXT")

    assert migrations.apply_migrations(engine, [(1, m1), (2, m2)]) == [1, 2]
    assert migrations.schema_version(engine) == 2
    assert calls == [1, 2]
    # Segunda pasada: nada pendiente
    assert migrations.apply_migrations(engine, [(1, m1), (2, m2)]) == []
    assert calls == [1, 2]
    # Si ya hay user_version 2, una migración nueva (3) sí se aplica
    assert migrations.apply_migrations(engine, [(1, m1), (2, m2), (3, lambda c: calls.append(3))]) == [3]


# --------------------------------------------------------------------------- backups


def test_backup_crea_tar_db_manifest_y_poda(app_dir, tmp_path):
    paths = updater.UpdaterPaths(app_dir)
    db = app_dir / "data" / "siem.db"
    base_time = datetime(2026, 12, 27, 10, 0, 0, tzinfo=timezone.utc)

    manifests = []
    for i in range(4):
        manifests.append(
            updater.create_backup(
                paths, db, reason="pre-update", version=f"0.0.0.{i}",
                now=base_time + timedelta(minutes=i), keep=2,
            )
        )
    # Retención: quedan los 2 más recientes
    remaining = updater.list_backups(paths)
    assert [m["id"] for m in remaining] == [manifests[3]["id"], manifests[2]["id"]]
    assert not (paths.backups_dir / f"{manifests[0]['id']}.tar.gz").exists()

    newest = remaining[0]
    assert newest["include_db"] is True and newest["has_db"] is True
    assert newest["sha256_db"] and newest["sha256_tar"]
    tar_path = paths.backups_dir / f"{newest['id']}.tar.gz"
    with tarfile.open(tar_path, "r:gz") as tf:
        names = set(tf.getnames())
    assert "app/main.py" in names and "deploy/siem-web.service" in names and "config/config.yaml" in names
    assert ".env" not in names
    assert not any(n == "data" or n.startswith("data/") for n in names)
    assert not any(n == "venv" or n.startswith("venv/") for n in names)

    # La copia SQLite es válida y tiene los datos
    assert db_value(paths.backups_dir / f"{newest['id']}.db") == "v1"

    # Backup sin BD
    no_db = updater.create_backup(paths, db, reason="manual", include_db=False, keep=10,
                                  now=base_time + timedelta(minutes=30))
    assert no_db["include_db"] is False and no_db["has_db"] is False


# --------------------------------------------------------------------------- actualización


def test_update_completa_swap_backup_validacion_y_reinicio(app_dir, tmp_path, monkeypatch):
    runner = FakeRunner()
    u = make_updater(app_dir, tmp_path, runner)
    (app_dir / "config" / "field_availability.yaml").write_text("generated_at: local\n")
    tar = make_release_tar(tmp_path / "rel.tar.gz", "0.0.0.2",
                           main_text="# main 0.0.0.2\n",
                           config_text="tenancy:\n  default_tenant: otro-tenant\n",
                           availability_text="generated_at: release\n")
    urls: list[str] = []
    patch_download(monkeypatch, tar, urls)

    rc = u.run({"action": "update", "tag": "v0.0.0.2", "requested_by": "admin"})
    assert rc == 0
    status = updater.read_status(u.paths)
    assert status["state"] == "success" and status["running"] is False
    assert status["from_version"] == "0.0.0.1" and status["to_version"] == "0.0.0.2"
    assert urls == ["https://github.com/alex-milla/cyber-siem/archive/refs/tags/v0.0.0.2.tar.gz"]

    # Código sustituido
    assert (app_dir / "app" / "main.py").read_text() == "# main 0.0.0.2\n"
    assert (app_dir / "VERSION").read_text().strip() == "0.0.0.2"
    # Protegidos intactos: .env, data, venv y config.yaml del usuario
    assert "secreto-no-tocar" in (app_dir / ".env").read_text()
    assert db_value(app_dir / "data" / "siem.db") == "v1"
    assert (app_dir / "venv" / "bin" / "python").exists()
    assert "mio" in (app_dir / "config" / "config.yaml").read_text()
    # La matriz de campos generada por el sondeo tampoco se pisa en una actualización
    assert (app_dir / "config" / "field_availability.yaml").read_text() == "generated_at: local\n"

    # Unidades renderizadas con la ruta real
    web_unit = (tmp_path / "systemd" / "siem-web.service").read_text()
    assert f"WorkingDirectory={app_dir}" in web_unit and "__APP_DIR__" not in web_unit
    assert (tmp_path / "systemd" / "siem-update.service").exists()

    # Orden de operaciones: selfcheck sobre staging, migraciones y reinicio
    cmds = runner.commands()
    assert any("app.selfcheck" in c for c in cmds)
    assert any("-m app.migrations" in c for c in cmds)
    assert any("systemctl daemon-reload" in c for c in cmds)
    assert any("systemctl enable --now siem-poller.timer" in c for c in cmds)
    assert any("systemctl restart siem-poller.timer" in c for c in cmds)  # re-aplica OnUnitActiveSec tras actualizar
    assert any("systemctl restart siem-web.service" in c for c in cmds)
    assert not any("pip install" in c for c in cmds)  # requirements sin cambios

    # Backup pre-update creado y staging limpio
    backups = updater.list_backups(u.paths)
    assert len(backups) == 1 and backups[0]["id"] == status["backup_id"]
    assert backups[0]["to_version"] == "0.0.0.2"
    assert not u.paths.staging_dir.exists()
    history = updater.read_history(u.paths)
    assert history[-1]["state"] == "success" and history[-1]["requested_by"] == "admin"
    assert "Actualizado de 0.0.0.1 a 0.0.0.2" in updater.read_log_tail(u.paths)


def test_update_rechaza_version_igual_o_anterior(app_dir, tmp_path, monkeypatch):
    u = make_updater(app_dir, tmp_path)
    patch_download(monkeypatch, make_release_tar(tmp_path / "rel.tar.gz", "0.0.0.1"))
    rc = u.run({"action": "update", "tag": "v0.0.0.1"})
    assert rc == 1
    status = updater.read_status(u.paths)
    assert status["state"] == "failed" and "no es más nueva" in status["message"]
    assert updater.list_backups(u.paths) == []


def test_update_pip_falla_no_toca_nada(app_dir, tmp_path, monkeypatch):
    def handler(cmd, cwd, env):
        if "pip" in cmd[0] or "pip install" in " ".join(cmd):
            return subprocess.CompletedProcess(cmd, 1, "", "pip roto")
        return None

    runner = FakeRunner(handler)
    u = make_updater(app_dir, tmp_path, runner)
    tar = make_release_tar(tmp_path / "rel.tar.gz", "0.0.0.2", requirements="fastapi>=0.115\nnueva-dep>=1\n")
    patch_download(monkeypatch, tar)

    rc = u.run({"action": "update", "tag": "v0.0.0.2"})
    assert rc == 1
    status = updater.read_status(u.paths)
    assert status["state"] == "failed" and "pip" in (status["error"] or "").lower()
    assert (app_dir / "app" / "main.py").read_text() == "# main 0.0.0.1\n"
    assert any("pip install" in c for c in runner.commands())
    assert not any("systemctl restart" in c for c in runner.commands())
    # El backup previo sí se creó
    assert len(updater.list_backups(u.paths)) == 1


def test_update_validacion_fallida_no_modifica_produccion(app_dir, tmp_path, monkeypatch):
    def handler(cmd, cwd, env):
        if "app.selfcheck" in cmd:
            return subprocess.CompletedProcess(cmd, 1, '{"ok": false}', "")
        return None

    runner = FakeRunner(handler)
    u = make_updater(app_dir, tmp_path, runner)
    patch_download(monkeypatch, make_release_tar(tmp_path / "rel.tar.gz", "0.0.0.2", main_text="# nuevo\n"))

    rc = u.run({"action": "update", "tag": "v0.0.0.2"})
    assert rc == 1
    status = updater.read_status(u.paths)
    assert status["state"] == "failed" and "selfcheck" in (status["error"] or "")
    # Producción intacta y sin reinicio
    assert (app_dir / "app" / "main.py").read_text() == "# main 0.0.0.1\n"
    assert (app_dir / "VERSION").read_text().strip() == "0.0.0.1"
    assert not any("systemctl restart" in c for c in runner.commands())
    assert not any("app.migrations" in c for c in runner.commands())
    assert not u.paths.staging_dir.exists()


def test_update_fallo_tras_swap_hace_rollback_automatico(app_dir, tmp_path, monkeypatch):
    db = app_dir / "data" / "siem.db"
    migrated = {"done": False}

    def handler(cmd, cwd, env):
        joined = " ".join(cmd)
        if "-m app.migrations" in joined and not migrated["done"]:
            # Simula una migración que modifica la BD real antes de fallar
            migrated["done"] = True
            conn = sqlite3.connect(str(db))
            conn.execute("UPDATE meta SET v='v2' WHERE k='version'")
            conn.commit()
            conn.close()
        return None

    runner = FakeRunner(handler)
    u = make_updater(app_dir, tmp_path, runner)
    # update: sano; rollback: sano
    health = iter([True, True])
    u.health_ok = lambda: next(health, True)
    # Tras el swap y las migraciones, el reinicio "rompe" el servicio: health falla
    u.health_attempts = 1
    first_check = {"n": 0}

    def fake_health():
        first_check["n"] += 1
        return first_check["n"] != 1  # 1ª comprobación (tras reiniciar v0.0.0.2) falla; luego OK

    u.health_ok = fake_health
    patch_download(monkeypatch, make_release_tar(tmp_path / "rel.tar.gz", "0.0.0.2", main_text="# main 0.0.0.2\n"))

    rc = u.run({"action": "update", "tag": "v0.0.0.2"})
    assert rc == 1
    status = updater.read_status(u.paths)
    assert status["state"] == "rolled_back"
    assert status["from_version"] == "0.0.0.1"
    assert "rollback" in (status["error"] or "").lower() or "no responde" in (status["error"] or "").lower()
    # Código y BD restaurados a la versión anterior
    assert (app_dir / "app" / "main.py").read_text() == "# main 0.0.0.1\n"
    assert (app_dir / "VERSION").read_text().strip() == "0.0.0.1"
    assert db_value(db) == "v1"
    # Se paró el servicio, se restauró, se re-renderizaron unidades y se reinició
    cmds = runner.commands()
    assert any("systemctl stop siem-web.service" in c for c in cmds)
    restarts = [c for c in cmds if "systemctl restart siem-web.service" in c]
    assert len(restarts) >= 2  # uno tras el swap y otro tras el rollback
    # El backup sigue disponible para restaurar a mano
    assert len(updater.list_backups(u.paths)) == 1
    assert updater.read_history(u.paths)[-1]["state"] == "rolled_back"


def test_rollback_codigo_conserva_poll_run_columnas_nuevas_y_matriz(app_dir, tmp_path):
    from ingest.schema import ensure_clickhouse_schema
    from tests.conftest import FakeClickHouse

    paths = updater.UpdaterPaths(app_dir)
    db = app_dir / "data" / "siem.db"
    matrix_path = app_dir / "config" / "field_availability.yaml"
    matrix_path.write_text("generated_at: local-pre-rollback\n")
    # Estado v0.0.0.23 en SQLite (poll_run) y ClickHouse (columnas v2 ya aplicadas)
    conn = sqlite3.connect(str(db))
    conn.execute(
        "CREATE TABLE IF NOT EXISTS poll_run (id INTEGER PRIMARY KEY, zone_id TEXT, "
        "domain TEXT, kind TEXT, started_at DATETIME, finished_at DATETIME, "
        "window_from DATETIME, window_to DATETIME, events_downloaded INTEGER DEFAULT 0, "
        "events_inserted INTEGER DEFAULT 0, events_skipped INTEGER DEFAULT 0, "
        "truncated BOOLEAN DEFAULT 0, max_sample_interval INTEGER DEFAULT 1, "
        "lag_minutes INTEGER DEFAULT 0, gap_detected BOOLEAN DEFAULT 0, "
        "gap_from DATETIME, gap_to DATETIME, error TEXT, details_json TEXT DEFAULT '{}')"
    )
    conn.execute(
        "INSERT INTO poll_run (zone_id, domain, kind, started_at, details_json) "
        "VALUES ('zone-net', 'alexmilla.net', 'poll', '2027-01-01 10:00:00', '{}')"
    )
    conn.commit()
    conn.close()
    ch = FakeClickHouse()
    ensure_clickhouse_schema(ch)
    assert {"host", "query_redacted", "event_hash"} <= ch.columns["events"]
    assert "challenged" in ch.columns["daily_stats"]

    (app_dir / "app" / "main.py").write_text("# viejo v0.0.0.22 sin ingesta v2\n")
    backup = updater.create_backup(paths, db, reason="pre-update", version="0.0.0.22")
    # Simular código nuevo tras actualizar (la matriz local sigue siendo la del sondeo)
    (app_dir / "app" / "main.py").write_text("# nuevo v0.0.0.23\n")
    matrix_path.write_text("generated_at: local-pre-rollback\n")
    u = make_updater(app_dir, tmp_path)
    rc = u.run({"action": "restore", "backup_id": backup["id"], "restore_db": False})
    assert rc == 0
    assert (app_dir / "app" / "main.py").read_text() == "# viejo v0.0.0.22 sin ingesta v2\n"
    # poll_run y sus filas no se tocan al restaurar solo código
    conn = sqlite3.connect(str(db))
    row = conn.execute("SELECT zone_id, kind FROM poll_run").fetchone()
    conn.close()
    assert row == ("zone-net", "poll")
    # La matriz de campos local se preserva tras el rollback
    assert matrix_path.read_text() == "generated_at: local-pre-rollback\n"
    # Las columnas ClickHouse aditivas permanecen (el rollback de código no las borra)
    assert {"host", "query_redacted", "event_hash"} <= ch.columns["events"]
    assert "challenged" in ch.columns["daily_stats"]
    assert not any("DROP" in c.upper() for c in ch.commands)


def test_lock_impide_dos_operaciones_a_la_vez(app_dir, tmp_path):
    u1 = make_updater(app_dir, tmp_path)
    paths = u1.paths
    assert updater.acquire_lock(paths) is True
    try:
        assert updater.is_running(paths) is True
        assert u1.run({"action": "update", "tag": "v0.0.0.2"}) == 2
    finally:
        updater.release_lock(paths)
    assert updater.is_running(paths) is False


# --------------------------------------------------------------------------- restauración


def test_restore_codigo_y_bd_con_copia_previa(app_dir, tmp_path):
    paths = updater.UpdaterPaths(app_dir)
    db = app_dir / "data" / "siem.db"
    # Estado antiguo que se respalda
    (app_dir / "app" / "main.py").write_text("# viejo\n")
    conn = sqlite3.connect(str(db))
    conn.execute("UPDATE meta SET v='viejo' WHERE k='version'")
    conn.commit()
    conn.close()
    backup = updater.create_backup(paths, db, reason="pre-update", version="0.0.0.1", now=datetime(2026, 1, 1, tzinfo=timezone.utc))

    # Estado actual más nuevo
    (app_dir / "app" / "main.py").write_text("# nuevo\n")
    conn = sqlite3.connect(str(db))
    conn.execute("UPDATE meta SET v='nuevo' WHERE k='version'")
    conn.commit()
    conn.close()

    runner = FakeRunner()
    u = make_updater(app_dir, tmp_path, runner)
    rc = u.run({"action": "restore", "backup_id": backup["id"], "restore_db": True, "requested_by": "admin"})
    assert rc == 0
    status = updater.read_status(u.paths)
    assert status["state"] == "success" and status["action"] == "restore"
    assert (app_dir / "app" / "main.py").read_text() == "# viejo\n"
    assert db_value(db) == "viejo"
    # Se creó una copia previa del estado actual (pre-restore) y se conserva el backup original
    backups = updater.list_backups(u.paths)
    assert len(backups) == 2
    assert any(b["reason"] == "pre-restore" for b in backups)
    assert any(b["id"] == backup["id"] for b in backups)
    cmds = runner.commands()
    assert any("systemctl stop siem-web.service" in c for c in cmds)
    assert any("systemctl restart siem-web.service" in c for c in cmds)
    assert any("pip install" in c for c in cmds)


def test_restore_solo_codigo_no_toca_la_bd(app_dir, tmp_path):
    paths = updater.UpdaterPaths(app_dir)
    db = app_dir / "data" / "siem.db"
    (app_dir / "app" / "main.py").write_text("# viejo\n")
    backup = updater.create_backup(paths, db, reason="manual", version="0.0.0.1")
    (app_dir / "app" / "main.py").write_text("# nuevo\n")
    u = make_updater(app_dir, tmp_path)
    assert u.run({"action": "restore", "backup_id": backup["id"], "restore_db": False}) == 0
    assert (app_dir / "app" / "main.py").read_text() == "# viejo\n"
    assert db_value(db) == "v1"


def test_restore_backup_inexistente_o_id_invalido(app_dir, tmp_path):
    u = make_updater(app_dir, tmp_path)
    assert u.run({"action": "restore", "backup_id": "no-existe-123"}) == 1
    assert updater.read_status(u.paths)["state"] == "failed"
    assert u.run({"action": "restore", "backup_id": "../../etc/passwd"}) == 1


def test_restore_fallido_deshace_con_copia_previa(app_dir, tmp_path):
    paths = updater.UpdaterPaths(app_dir)
    db = app_dir / "data" / "siem.db"
    (app_dir / "app" / "main.py").write_text("# viejo\n")
    backup = updater.create_backup(paths, db, reason="manual", version="0.0.0.1")
    (app_dir / "app" / "main.py").write_text("# actual\n")

    runner = FakeRunner()
    u = make_updater(app_dir, tmp_path, runner)
    checks = {"n": 0}

    def fake_health():
        checks["n"] += 1
        return checks["n"] != 1  # tras restaurar el backup falla; tras deshacer, OK

    u.health_ok = fake_health
    rc = u.run({"action": "restore", "backup_id": backup["id"], "restore_db": False})
    assert rc == 1
    status = updater.read_status(u.paths)
    assert status["state"] == "rolled_back"
    assert (app_dir / "app" / "main.py").read_text() == "# actual\n"


# --------------------------------------------------------------------------- GitHub / caché


def test_fetch_latest_release_parseo_y_cache(tmp_path):
    calls = []

    def fake_http(url, token=None):
        calls.append(url)
        return {
            "tag_name": "v9.9.9.9",
            "name": "Nueva versión",
            "body": "Notas **importantes**",
            "html_url": "https://github.com/alex-milla/cyber-siem/releases/tag/v9.9.9.9",
            "published_at": "2026-12-27T10:00:00Z",
        }

    rel = updater.fetch_latest_release(base_dir=tmp_path, force=True, http_get=fake_http)
    assert rel["tag"] == "v9.9.9.9" and rel["version"] == "9.9.9.9"
    assert rel["tarball_url"] == "https://github.com/alex-milla/cyber-siem/archive/refs/tags/v9.9.9.9.tar.gz"
    assert rel["body"] == "Notas **importantes**"
    assert len(calls) == 1 and "releases/latest" in calls[0]

    # Segunda llamada sin force: caché (no llama a la red)
    again = updater.fetch_latest_release(base_dir=tmp_path, http_get=fake_http)
    assert again["cached"] is True and again["tag"] == "v9.9.9.9"
    assert len(calls) == 1
    assert updater.read_latest_release(updater.UpdaterPaths(tmp_path))["version"] == "9.9.9.9"

    # force refresca; la caché caducada también
    updater.fetch_latest_release(base_dir=tmp_path, force=True, http_get=fake_http)
    assert len(calls) == 2
    later = datetime.now(timezone.utc) + timedelta(seconds=updater.RELEASE_CACHE_TTL + 5)
    updater.fetch_latest_release(base_dir=tmp_path, http_get=fake_http, now=later)
    assert len(calls) == 3

    def bad_http(url, token=None):
        return {"tag_name": "main"}

    with pytest.raises(ValueError, match="Tag de release no válido"):
        updater.fetch_latest_release(base_dir=tmp_path / "otra", force=True, http_get=bad_http)


def test_read_status_sin_fichero_es_idle(tmp_path):
    status = updater.read_status(updater.UpdaterPaths(tmp_path))
    assert status["state"] == "idle" and status["running"] is False
    assert updater.list_backups(updater.UpdaterPaths(tmp_path)) == []
    assert updater.read_log_tail(updater.UpdaterPaths(tmp_path)) == ""
    assert updater.read_history(updater.UpdaterPaths(tmp_path)) == []
