"""Tests de ajustes editables (Admin → Ajustes): overrides en BD, validación, timer systemd y web."""
from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml
from sqlalchemy import create_engine
from sqlmodel import Session, SQLModel, select

from app import settings as st
from app.models import AppSetting
from tests.web_fakes import build_web_env

SOURCE_DIR = Path(__file__).resolve().parent.parent


class FakeRunner:
    def __init__(self, *, rc: int = 0, stdout: str = "", stderr: str = "", raise_exc: Exception | None = None, handler=None):
        self.calls: list[list[str]] = []
        self.rc = rc
        self.stdout = stdout
        self.stderr = stderr
        self.raise_exc = raise_exc
        self.handler = handler

    def __call__(self, cmd, timeout=30):
        self.calls.append(list(cmd))
        if self.raise_exc is not None:
            raise self.raise_exc
        if self.handler is not None:
            res = self.handler(cmd)
            if res is not None:
                return res
        return subprocess.CompletedProcess(cmd, self.rc, self.stdout, self.stderr)


def make_db(tmp_path):
    eng = create_engine(f"sqlite:///{(tmp_path / 'set.db').as_posix()}")
    SQLModel.metadata.create_all(eng)
    return eng


# --------------------------------------------------------------------------- validación y overrides


def test_catalogo_y_valores_por_defecto():
    specs = {s.key: s for s in st.SPECS}
    assert specs["cloudflare.poll_interval_min"].default == 60
    assert specs["cloudflare.poll_interval_min"].minimum == 5 and specs["cloudflare.poll_interval_min"].maximum == 1440
    assert specs["detection.window_hours"].default == 26
    assert specs["reports.ai_summary"].kind == "bool"
    assert specs["detection.whitelist.exclude_ua_regex"].kind == "regex_list"
    # Valores por defecto del repo: poller cada hora
    cfg = yaml.safe_load((SOURCE_DIR / "config" / "config.yaml").read_text(encoding="utf-8"))
    assert cfg["cloudflare"]["poll_interval_min"] == 60
    timer = (SOURCE_DIR / "deploy" / "siem-poller.timer").read_text(encoding="utf-8")
    assert "OnUnitActiveSec=60min" in timer and "Persistent=true" in timer


def test_parse_input_validaciones():
    spec_int = st.SPECS_BY_KEY["cloudflare.poll_interval_min"]
    assert st.parse_input(spec_int, "60") == 60 and st.parse_input(spec_int, 1440) == 1440
    for bad, msg in [("abc", "entero"), ("4", "entre 5 y 1440"), ("1441", "entre 5 y 1440"), ("", "entero")]:
        with pytest.raises(st.SettingsError, match=msg):
            st.parse_input(spec_int, bad)

    spec_bool = st.SPECS_BY_KEY["reports.ai_summary"]
    assert st.parse_input(spec_bool, "1") is True and st.parse_input(spec_bool, "on") is True
    assert st.parse_input(spec_bool, "0") is False and st.parse_input(spec_bool, "") is False
    assert st.parse_input(spec_bool, True) is True
    with pytest.raises(st.SettingsError, match="booleano"):
        st.parse_input(spec_bool, "quizas")

    spec_ips = st.SPECS_BY_KEY["detection.whitelist.exclude_ips"]
    assert st.parse_input(spec_ips, "203.0.113.10\n\n 2001:0db8::0001 \n") == ["203.0.113.10", "2001:db8::1"]
    assert st.parse_input(spec_ips, "") == []
    with pytest.raises(st.SettingsError, match="IP no válida"):
        st.parse_input(spec_ips, "203.0.113.10\nno-es-ip")

    spec_re = st.SPECS_BY_KEY["detection.whitelist.exclude_ua_regex"]
    assert st.parse_input(spec_re, "(?i)wordpress/.*cron") == ["(?i)wordpress/.*cron"]
    with pytest.raises(st.SettingsError, match="regex no válida"):
        st.parse_input(spec_re, "(mal")
    with pytest.raises(st.SettingsError, match="máximo 100"):
        st.parse_input(spec_ips, "\n".join(f"10.0.0.{i}" for i in range(1, 102)))
    with pytest.raises(st.SettingsError, match="demasiado larga"):
        st.parse_input(st.SPECS_BY_KEY["detection.whitelist.exclude_paths"], "/" + "x" * 300)


def test_guardar_overrides_efectivos_y_aplicar_sobre_cfg(tmp_path, monkeypatch):
    monkeypatch.setenv("SQLITE_PATH", str(tmp_path / "set.db"))
    eng = make_db(tmp_path)
    base_cfg = {
        "cloudflare": {"poll_interval_min": 60, "fetch_limit": 1000, "lookback_hours": 24,
                       "overlap_minutes": 10, "daily_stats_refresh_days": 2},
        "detection": {"window_hours": 26, "feeds_enabled": True, "whitelist": {"exclude_ips": []}},
        "reports": {"ai_summary": True},
    }
    with Session(eng) as s:
        eff = st.effective_settings(s, cfg=base_cfg)
        assert eff["cloudflare.poll_interval_min"] == 60 and eff["detection.window_hours"] == 26
        assert eff["reports.ai_summary"] is True and eff["detection.whitelist.exclude_ips"] == []

        errors = st.save_settings(s, {
            "cloudflare.poll_interval_min": "180",
            "cloudflare.fetch_limit": "2500",
            "detection.window_hours": "48",
            "detection.feeds_enabled": "0",
            "detection.whitelist.exclude_ips": "203.0.113.10\n198.51.100.7",
            "detection.whitelist.exclude_ua_regex": "(?i)wordpress/.*cron",
            "detection.whitelist.exclude_paths": "/wp-cron.php",
            "reports.ai_summary": "0",
        })
        assert errors == []
        rows = {r.key: r.value for r in s.exec(select(AppSetting)).all()}
        assert rows["cloudflare.poll_interval_min"] == "180" and rows["detection.feeds_enabled"] == "false"
        assert json.loads(rows["detection.whitelist.exclude_ips"]) == ["203.0.113.10", "198.51.100.7"]

        eff = st.effective_settings(s, cfg=base_cfg)
        assert eff["cloudflare.poll_interval_min"] == 180 and eff["cloudflare.lookback_hours"] == 24  # sin override → YAML
        assert eff["detection.window_hours"] == 48 and eff["detection.feeds_enabled"] is False
        assert eff["detection.whitelist.exclude_ua_regex"] == ["(?i)wordpress/.*cron"]
        assert eff["reports.ai_summary"] is False

        merged = st.apply_overrides(base_cfg)
        assert base_cfg["cloudflare"]["poll_interval_min"] == 60  # no muta el original
        assert merged["cloudflare"]["poll_interval_min"] == 180 and merged["cloudflare"]["fetch_limit"] == 2500
        assert merged["detection"]["window_hours"] == 48 and merged["detection"]["feeds_enabled"] is False
        assert merged["detection"]["whitelist"]["exclude_ips"] == ["203.0.113.10", "198.51.100.7"]
        assert merged["detection"]["whitelist"]["exclude_paths"] == ["/wp-cron.php"]
        assert merged["reports"]["ai_summary"] is False

        # Valores inválidos: no se guarda nada parcialmente
        errors = st.save_settings(s, {
            "cloudflare.poll_interval_min": "99999",
            "cloudflare.fetch_limit": "5000",
            "detection.whitelist.exclude_ips": "mala-ip",
        })
        assert any("entre 5 y 1440" in e for e in errors) and any("IP no válida" in e for e in errors)
        rows2 = {r.key: r.value for r in s.exec(select(AppSetting)).all()}
        assert rows2["cloudflare.fetch_limit"] == "2500"  # no cambió


def test_apply_overrides_sin_bd_no_crea_ni_falla(tmp_path, monkeypatch):
    monkeypatch.setenv("SQLITE_PATH", str(tmp_path / "no-existe.db"))
    cfg = {"cloudflare": {"poll_interval_min": 15}}
    out = st.apply_overrides(cfg)
    assert out == {"cloudflare": {"poll_interval_min": 15}}
    assert not (tmp_path / "no-existe.db").exists()


# --------------------------------------------------------------------------- timer systemd


def test_override_timer_contenido_y_aplicar(tmp_path, monkeypatch):
    monkeypatch.setenv("SQLITE_PATH", str(tmp_path / "t.db"))
    monkeypatch.setenv("SIEM_SYSTEMD_DIR", str(tmp_path / "systemd"))
    eng = make_db(tmp_path)
    with Session(eng) as s:
        st.save_settings(s, {"cloudflare.poll_interval_min": "120"})
        runner = FakeRunner()
        ok, err = st.apply_poller_timer(s, runner=runner)
        assert ok is True and err == ""
        override = tmp_path / "systemd" / "siem-poller.timer.d" / "override.conf"
        assert override.is_file()
        text = override.read_text(encoding="utf-8")
        assert "[Timer]" in text and "OnUnitActiveSec=120min" in text and "Persistent=true" in text
        assert "OnBootSec=2min" in text and "AccuracySec=30s" in text
        assert runner.calls == [["systemctl", "daemon-reload"], ["systemctl", "restart", "siem-poller.timer"]]
        assert not list(override.parent.glob("*.tmp"))

        # Fallo de systemctl -> (False, detalle)
        bad = FakeRunner(rc=1, stderr="Failed to restart siem-poller.timer: boom")
        ok, err = st.apply_poller_timer(s, runner=bad)
        assert ok is False and "boom" in err and "restart siem-poller.timer" in err
        # Excepción (sin systemd) -> (False, detalle)
        ok, err = st.apply_poller_timer(s, runner=FakeRunner(raise_exc=FileNotFoundError("systemctl no encontrado")))
        assert ok is False and "systemctl no encontrado" in err

    assert st.poller_override_text(15).count("OnUnitActiveSec=15min") == 1
    assert "siem-poller.timer.d" in str(st.poller_override_path(tmp_path / "x"))


def test_timer_status_parsea_json_o_devuelve_vacio(tmp_path):
    payload = json.dumps([
        {"unit": "siem-poller.timer", "activates": "siem-poller.service", "next": "Sun 2026-12-27 12:00:00 UTC",
         "left": "45min", "last": "Sun 2026-12-27 11:00:00 UTC"},
        {"unit": "siem-backup.timer", "activates": "siem-backup.service", "next": "n/a", "left": "n/a", "last": "n/a"},
    ])
    res = st.timer_status(FakeRunner(stdout=payload))
    assert [t["unit"] for t in res] == ["siem-poller.timer", "siem-backup.timer"]
    assert res[0]["left"] == "45min" and res[0]["activates"] == "siem-poller.service"
    assert st.timer_status(FakeRunner(rc=1)) == []
    assert st.timer_status(FakeRunner(stdout="no-json")) == []
    assert st.timer_status(FakeRunner(raise_exc=FileNotFoundError())) == []


# --------------------------------------------------------------------------- web /admin/settings


GLYPH = {"cloudflare.poll_interval_min": "60", "cloudflare.fetch_limit": "1000", "cloudflare.lookback_hours": "24",
         "cloudflare.overlap_minutes": "10", "cloudflare.daily_stats_refresh_days": "2",
         "detection.window_hours": "26", "detection.feeds_enabled": "1",
         "detection.whitelist.exclude_ips": "", "detection.whitelist.exclude_ua_regex": "",
         "detection.whitelist.exclude_paths": "", "reports.ai_summary": "1"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    e = build_web_env(tmp_path, monkeypatch)
    monkeypatch.setenv("SIEM_SYSTEMD_DIR", str(tmp_path / "systemd"))
    return e


def test_pagina_settings_solo_admin(env):
    r = env.client.get("/admin/settings")
    assert r.status_code == 303 and r.headers["location"] == "/login"
    for username in ("analyst", "client"):
        env.login(username)
        assert env.client.get("/admin/settings").status_code == 403
        assert env.client.post("/admin/settings", data=GLYPH).status_code == 403
    env.login("admin")
    r = env.client.get("/admin/settings")
    assert r.status_code == 200
    assert "Ajustes" in r.text and "Ingesta Cloudflare" in r.text and "Detección" in r.text and "Informes" in r.text
    assert 'href="/admin/settings"' in r.text
    assert 'name="cloudflare.poll_interval_min" value="60"' in r.text  # valor del YAML (60)
    assert 'name="detection.window_hours" value="26"' in r.text
    assert "Programadores (systemd)" in r.text


def test_guardar_ajustes_aplica_timer_y_overrides(env, monkeypatch):
    calls: list[list[str]] = []

    def runner(cmd, timeout=30):
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(st, "_default_runner", runner)
    env.login("admin")
    data = dict(GLYPH)
    data.update({
        "cloudflare.poll_interval_min": "120",
        "cloudflare.fetch_limit": "2000",
        "cloudflare.daily_stats_refresh_days": "3",
        "detection.window_hours": "48",
        "detection.whitelist.exclude_ips": "203.0.113.10\n 198.51.100.7 ",
        "detection.whitelist.exclude_ua_regex": "(?i)wordpress/.*cron",
        "detection.whitelist.exclude_paths": "/wp-cron.php",
    })
    del data["detection.feeds_enabled"]  # checkbox desmarcado
    r = env.client.post("/admin/settings", data=data)
    assert r.status_code == 303 and r.headers["location"] == "/admin/settings?ok=saved"
    assert ["systemctl", "daemon-reload"] in calls
    assert ["systemctl", "restart", "siem-poller.timer"] in calls
    override = Path(env.tmp_path if hasattr(env, "tmp_path") else "") if False else None
    # fichero override en el directorio systemd del test
    import os as _os

    sysd = Path(_os.environ["SIEM_SYSTEMD_DIR"])
    assert "OnUnitActiveSec=120min" in (sysd / "siem-poller.timer.d" / "override.conf").read_text(encoding="utf-8")

    from app import settings as settings_mod

    with Session(env.engine) as s:
        eff = settings_mod.effective_settings(s)
        assert eff["cloudflare.poll_interval_min"] == 120 and eff["cloudflare.fetch_limit"] == 2000
        assert eff["cloudflare.daily_stats_refresh_days"] == 3 and eff["cloudflare.lookback_hours"] == 24
        assert eff["detection.window_hours"] == 48 and eff["detection.feeds_enabled"] is False
        assert eff["detection.whitelist.exclude_ips"] == ["203.0.113.10", "198.51.100.7"]
        assert eff["detection.whitelist.exclude_paths"] == ["/wp-cron.php"]
        assert eff["reports.ai_summary"] is True
        merged = settings_mod.apply_overrides({"cloudflare": {"poll_interval_min": 60}, "detection": {"whitelist": {}}}, s)
        assert merged["cloudflare"]["poll_interval_min"] == 120
        assert merged["detection"]["window_hours"] == 48 and merged["detection"]["feeds_enabled"] is False
        assert merged["detection"]["whitelist"]["exclude_ua_regex"] == ["(?i)wordpress/.*cron"]

    r = env.client.get("/admin/settings?ok=saved")
    assert r.status_code == 200 and "Ajustes guardados correctamente" in r.text
    assert "override BD" in r.text
    assert 'name="cloudflare.poll_interval_min" value="120"' in r.text
    assert "203.0.113.10" in r.text and "/wp-cron.php" in r.text

    # Desactivar checkboxes
    data2 = dict(data)
    data2["cloudflare.poll_interval_min"] = "120"
    data2["reports.ai_summary"] = "0" if False else ""
    # reports.ai_summary ausente = desmarcado
    data2.pop("reports.ai_summary")
    data2["cloudflare.fetch_limit"] = "1000"
    data2["cloudflare.daily_stats_refresh_days"] = "2"
    data2["detection.window_hours"] = "26"
    r = env.client.post("/admin/settings", data={k: v for k, v in data2.items() if k != "reports.ai_summary"})
    assert r.status_code == 303
    with Session(env.engine) as s:
        assert settings_mod.effective_settings(s)["reports.ai_summary"] is False


def test_validaciones_y_fallo_timer(env, monkeypatch):
    calls: list[list[str]] = []
    monkeypatch.setattr(st, "_default_runner", lambda cmd, timeout=30: (calls.append(list(cmd)) or subprocess.CompletedProcess(cmd, 0, "", "")))
    env.login("admin")
    bad = dict(GLYPH)
    bad["cloudflare.poll_interval_min"] = "2"
    bad["detection.whitelist.exclude_ips"] = "no-es-ip"
    bad["detection.whitelist.exclude_ua_regex"] = "(mal"
    r = env.client.post("/admin/settings", data=bad)
    assert r.status_code == 400
    assert "entre 5 y 1440" in r.text and "IP no válida" in r.text and "regex no válida" in r.text
    # No se aplica el timer si hay errores (solo se consulta list-timers para pintar la página)
    assert not any(("daemon-reload" in " ".join(c)) or ("restart" in " ".join(c)) for c in calls)
    with Session(env.engine) as s:
        assert s.exec(select(AppSetting)).all() == []
    assert 'value="2"' in r.text  # conserva lo enviado para corregir

    # Guardado OK pero systemctl falla -> 200 con aviso y ajustes guardados
    monkeypatch.setattr(st, "_default_runner", lambda cmd, timeout=30: subprocess.CompletedProcess(cmd, 1, "", "systemctl: fallo simulado"))
    good = dict(GLYPH)
    good["cloudflare.poll_interval_min"] = "90"
    r = env.client.post("/admin/settings", data=good)
    assert r.status_code == 200
    assert "Ajustes guardados, pero no se pudo aplicar el programador" in r.text and "fallo simulado" in r.text
    with Session(env.engine) as s:
        assert st.effective_settings(s)["cloudflare.poll_interval_min"] == 90
    import os as _os

    sysd = Path(_os.environ["SIEM_SYSTEMD_DIR"])
    assert "OnUnitActiveSec=90min" in (sysd / "siem-poller.timer.d" / "override.conf").read_text(encoding="utf-8")


def test_pagina_muestra_timers(env, monkeypatch):
    payload = json.dumps([{"unit": "siem-poller.timer", "activates": "siem-poller.service",
                           "next": "Sun 2026-12-27 12:00:00 UTC", "left": "45min", "last": "Sun 2026-12-27 11:00:00 UTC"}])
    monkeypatch.setattr(st, "_default_runner", lambda cmd, timeout=5: subprocess.CompletedProcess(cmd, 0, payload if "list-timers" in cmd else "", ""))
    env.login("admin")
    r = env.client.get("/admin/settings")
    assert r.status_code == 200
    assert "siem-poller.timer" in r.text and "45min" in r.text and "Sun 2026-12-27 12:00:00 UTC" in r.text
