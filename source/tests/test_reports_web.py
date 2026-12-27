"""Tests web de informes: página /reports, generación, listado, descargas y aislamiento."""
from __future__ import annotations

import re
import subprocess
import sys
import types
from datetime import timedelta
from pathlib import Path

import pytest

from reports import weekly
from tests.web_fakes import build_web_env

SOURCE_DIR = Path(__file__).resolve().parent.parent


@pytest.fixture
def env(tmp_path, monkeypatch):
    env = build_web_env(tmp_path, monkeypatch)
    # Sin weasyprint por defecto (determinista): se genera MD + HTML
    monkeypatch.setitem(sys.modules, "weasyprint", None)
    env.ch.report_rows = [
        ("FROM siem.daily_stats FINAL", [
            ("zone-net", 1000, 20, 10, 50),
            ("zone-aie", 200, 5, 3, 8),
            ("zone-cli", 50, 1, 1, 2),
        ]),
        ("GROUP BY zone_id, client_ip", [("zone-net", "1.2.3.4", 300), ("zone-cli", "4.4.4.4", 50)]),
        ("GROUP BY zone_id, asn", [("zone-net", 9009, "M247", 120)]),
        ("GROUP BY zone_id, path", [("zone-net", "/wp-login.php", 250)]),
    ]
    return env


def _dates(env) -> dict[str, str]:
    return {
        "start": (env.today - timedelta(days=6)).isoformat(),
        "end": env.today.isoformat(),
    }


def _out_dir() -> Path:
    return weekly.default_out_dir()


def _links(html: str) -> list[str]:
    return re.findall(r'href="(/reports/files/[^"]+)"', html)


def test_pagina_reports_y_navegacion(env):
    r = env.client.get("/reports")
    assert r.status_code == 303 and r.headers["location"] == "/login"

    for username in ("admin", "analyst", "client"):
        env.login(username)
        r = env.client.get("/reports")
        assert r.status_code == 200
        assert "Informes" in r.text and "Generar informe" in r.text
        assert 'href="/reports"' in r.text  # enlace en la navegación
        assert "Todavía no hay informes generados" in r.text
    env.login("client")
    assert "Ámbito: <strong>tenant cliente-x</strong>" in env.client.get("/reports").text
    env.login("analyst")
    assert "Ámbito: <strong>tenant alex-proyectos</strong>" in env.client.get("/reports").text
    env.login("admin")
    assert "Ámbito: <strong>todos los dominios</strong>" in env.client.get("/reports").text


def test_admin_genera_lista_y_descarga_md_html(env):
    env.login("admin")
    r = env.client.post("/reports/generate", data=_dates(env))
    assert r.status_code == 303 and r.headers["location"].startswith("/reports?") and "ok=generated" in r.headers["location"]

    r = env.client.get("/reports?ok=generated")
    assert r.status_code == 200
    assert "Informe generado correctamente" in r.text
    assert "Informes generados (1)" in r.text
    assert "sin PDF" in r.text  # weasyprint no disponible en el test
    links = _links(r.text)
    md_links = [u for u in links if u.split("?")[0].endswith(".md")]
    html_links = [u for u in links if u.split("?")[0].endswith(".html")]
    assert len(md_links) == 1 and len(html_links) == 1
    assert not [u for u in links if u.split("?")[0].endswith(".pdf")]

    r = env.client.get(md_links[0])
    assert r.status_code == 200
    assert "text/markdown" in r.headers["content-type"]
    assert "attachment" in r.headers.get("content-disposition", "")
    md = r.text
    assert "# Informe semanal SIEM-LXC (" in md
    assert "| alexmilla.net | alex-proyectos | 1000 | 20 | 10 | 50 |" in md
    assert "| client.example | cliente-x | 50 | 1 | 1 | 2 |" in md
    assert "`1.2.3.4` (300)" in md and "AS9009 M247 (120)" in md and "`/wp-login.php` (250)" in md
    assert env.campaigns["aie"] in md  # campaña confirmada en el rango
    assert "_Sin análisis IA._" in md
    assert "cmp-20261227-net1" not in md  # la de zone-net sigue en estado new

    r = env.client.get(html_links[0])
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "attachment" in r.headers.get("content-disposition", "")
    assert "<title>Informe semanal SIEM-LXC" in r.text

    # Las consultas de ClickHouse del informe usan los parámetros correctos
    daily = next(p for flat, p in env.ch.queries if "FROM siem.daily_stats FINAL" in flat and "GROUP BY zone_id" in flat)
    assert set(daily["zones"]) == {"zone-net", "zone-aie", "zone-cli"}
    assert daily["day_from"].isoformat() == _dates(env)["start"] and daily["day_to"].isoformat() == _dates(env)["end"]


def test_generacion_scoped_aislamiento_por_tenant(env):
    env.login("analyst")
    r = env.client.post("/reports/generate", data=_dates(env))
    assert r.status_code == 303
    analyst_file = next(_out_dir().glob("weekly-*.md"))
    key_a = weekly.scope_key_for_zones([env.zones["net"], env.zones["aie"]])
    assert analyst_file.name.endswith(f"-{key_a}.md")
    md = analyst_file.read_text(encoding="utf-8")
    assert "alexmilla.net" in md and "aiexplore.tech" in md
    assert "client.example" not in md
    # Solo se han consultado sus zonas
    daily = next(p for flat, p in env.ch.queries if "FROM siem.daily_stats FINAL" in flat and "GROUP BY zone_id" in flat)
    assert set(daily["zones"]) == {env.zones["net"], env.zones["aie"]}

    r = env.client.get("/reports")
    assert analyst_file.name in r.text
    analyst_url = next(u for u in _links(r.text) if u.split("?")[0].endswith(".md"))
    assert env.client.get(analyst_url).status_code == 200

    # Cliente (otro tenant): no ve el informe del analista y no puede descargarlo
    env.login("client")
    r = env.client.get("/reports")
    assert r.status_code == 200 and analyst_file.name not in r.text
    assert env.client.get(f"/reports/files/{analyst_file.name}").status_code == 404
    r = env.client.post("/reports/generate", data=_dates(env))
    assert r.status_code == 303
    files = {p.name: p for p in _out_dir().glob("weekly-*.md")}
    client_file = next(p for n, p in files.items() if n != analyst_file.name)
    md_client = client_file.read_text(encoding="utf-8")
    assert "client.example" in md_client and "alexmilla.net" not in md_client
    assert client_file.name.endswith(f"-{weekly.scope_key_for_zones([env.zones['cli']])}.md")

    # El analista tampoco puede descargar el del cliente; el admin sí puede cualquiera
    env.login("analyst")
    assert env.client.get(f"/reports/files/{client_file.name}").status_code == 404
    env.login("admin")
    assert env.client.get(f"/reports/files/{client_file.name}").status_code == 200
    assert env.client.get(f"/reports/files/{analyst_file.name}").status_code == 200


def test_admin_filtrado_por_tenant_genera_informe_con_sufijo(env):
    env.login("admin")
    r = env.client.post("/reports/generate", data={**_dates(env), "tenant": str(env.tenant_b)})
    assert r.status_code == 303 and f"tenant={env.tenant_b}" in r.headers["location"]
    files = list(_out_dir().glob("weekly-*.md"))
    assert len(files) == 1 and files[0].name.endswith(f"-{weekly.scope_key_for_zones([env.zones['cli']])}.md")
    md = files[0].read_text(encoding="utf-8")
    assert "Ámbito: tenant cliente-x" in md and "client.example" in md and "alexmilla.net" not in md
    # El listado con ese tenant muestra el informe
    r = env.client.get(f"/reports?tenant={env.tenant_b}")
    assert files[0].name in r.text


def test_pdf_disponible_con_weasyprint(env, monkeypatch):
    class FakeHTML:
        def __init__(self, string=None, base_url=None):
            self.string = string

        def write_pdf(self, path):
            Path(path).write_bytes(b"%PDF-1.4 fake pdf")

    fake = types.ModuleType("weasyprint")
    fake.HTML = FakeHTML  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "weasyprint", fake)

    env.login("admin")
    r = env.client.post("/reports/generate", data=_dates(env))
    assert r.status_code == 303
    r = env.client.get("/reports")
    pdf_links = [u for u in _links(r.text) if u.split("?")[0].endswith(".pdf")]
    assert len(pdf_links) == 1
    r = env.client.get(pdf_links[0])
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/pdf"
    assert r.content.startswith(b"%PDF-1.4")
    assert "sin PDF" not in env.client.get("/reports").text


def test_generacion_validaciones_y_errores(env):
    env.login("admin")
    r = env.client.post("/reports/generate", data={"start": "mal", "end": _dates(env)["end"]})
    assert r.status_code == 400 and "Fecha no válida" in r.text
    r = env.client.post("/reports/generate", data={"start": _dates(env)["end"], "end": _dates(env)["start"]})
    assert r.status_code == 400 and "no puede ser posterior" in r.text
    old = (env.today - timedelta(days=60)).isoformat()
    r = env.client.post("/reports/generate", data={"start": old, "end": _dates(env)["end"]})
    assert r.status_code == 400 and "rango máximo" in r.text

    env.ch_available = False
    r = env.client.post("/reports/generate", data=_dates(env))
    assert r.status_code == 503 and "ClickHouse no disponible" in r.text
    assert not _out_dir().exists() or not list(_out_dir().glob("weekly-*"))

    # Error de ClickHouse a mitad de consulta: 502 controlado sin ficheros
    env.ch_available = True
    env.ch.fail = True
    r = env.client.post("/reports/generate", data=_dates(env))
    assert r.status_code == 502 and "No se ha podido generar el informe" in r.text
    assert not list(_out_dir().glob("weekly-*"))
    env.ch.fail = False


def test_descarga_nombres_invalidos_404(env):
    env.login("admin")
    for bad in ("no-existe.md", "weekly-malo.md", "weekly-2026-12-20_2026-12-26.md", "weekly-2026-12-20_2026-12-26-zzzzzzzz.md"):
        assert env.client.get(f"/reports/files/{bad}").status_code == 404, bad
    # Sin sesión: la ruta de descarga redirige a login (no filtra existencia)
    env.client.cookies.clear()
    r = env.client.get("/reports/files/no-existe.md")
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_cli_reports_help():
    res = subprocess.run([sys.executable, "-m", "reports.weekly", "--help"], cwd=str(SOURCE_DIR),
                         capture_output=True, text=True, timeout=60)
    assert res.returncode == 0 and "--start" in res.stdout and "--end" in res.stdout
