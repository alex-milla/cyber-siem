"""Tests web del contexto de campaña (fase 3 detección) y del CLI del motor."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlmodel import Session

from app.models import Campaign, Ioc
from tests.web_fakes import build_web_env

SOURCE_DIR = Path(__file__).resolve().parent.parent


@pytest.fixture
def env(tmp_path, monkeypatch):
    return build_web_env(tmp_path, monkeypatch)


def _add_detected_campaign(env) -> str:
    t0 = datetime(2026, 12, 26, 22, 0, tzinfo=timezone.utc)
    t1 = datetime(2026, 12, 26, 23, 40, tzinfo=timezone.utc)
    selector = {"version": 1, "rules": [{
        "rule_id": "wp-login-bruteforce", "name": "Fuerza bruta contra wp-login", "severity": "media",
        "where": {"path_in": ["/wp-login.php", "/xmlrpc.php"]},
        "group_by": ["client_ip", "zone_id"], "window_minutes": 5,
        "groups": [{"values": {"client_ip": "1.2.3.4", "zone_id": "zone-net"}, "count": 1274}],
    }]}
    with Session(env.engine) as s:
        s.add(Campaign(
            id="cmp-20261226-ctx01", zone_id="zone-net", started_at=t0, ended_at=t1,
            event_count=1274, status="new", severity="media",
            rule_id="wp-login-bruteforce", rule_name="Fuerza bruta contra wp-login",
            selector=json.dumps(selector), dedupe_key="dedupe-ctx-1",
            created_at=t0,
        ))
        s.add(Ioc(type="ip", value="5.6.7.8", source="manual", created_at=t0))
        s.add(Ioc(type="user_agent", value="ARTEX", source="artex", created_at=t0))
        s.add(Ioc(type="path_pattern", value="/xmlrpc.php", source="manual", created_at=t0))
        s.commit()
    return "cmp-20261226-ctx01"


def _set_context_rows(env) -> None:
    env.ch.context_rows = [
        ("SELECT count() FROM siem.events WHERE zone_id = {zone:String}", [(1274,)]),
        ("GROUP BY client_ip", [("1.2.3.4", 900), ("5.6.7.8", 374)]),
        ("GROUP BY asn", [(9009, "M247", 2, 1274)]),
        ("GROUP BY path", [("/wp-login.php", 1000), ("/xmlrpc.php", 274)]),
        ("GROUP BY user_agent", [("ARTEX-Scanner/1.2", 900), ("Go-http-client/2.0", 374)]),
        ("GROUP BY method", [("POST", 1200), ("GET", 74)]),
        ("GROUP BY action", [("block", 1270), ("managed_challenge", 4)]),
        ("GROUP BY country", [("XX", 24), ("RU", 12)]),
    ]


def test_detalle_campana_muestra_contexto_y_selector(env):
    cid = _add_detected_campaign(env)
    _set_context_rows(env)
    env.login("analyst")
    r = env.client.get(f"/campaigns/{cid}")
    assert r.status_code == 200
    text = r.text
    # v0.0.0.19: el contexto se muestra fusionado dentro de la evidencia
    assert "Distribución: ASNs, acciones WAF, países, métodos e IoCs" in text
    assert "Fuerza bruta contra wp-login" in text and "wp-login-bruteforce" in text
    assert "single_asn" in text and "AS9009" in text and "M247" in text
    assert "/wp-login.php" in text and "/xmlrpc.php" in text
    assert "ARTEX-Scanner/1.2" in text and "Go-http-client/2.0" in text
    assert "block: 1.270" in text and "managed_challenge: 4" in text
    assert "RU: 12" in text and "XX: 24" in text
    assert "ip:5.6.7.8" in text and "ua:ARTEX" in text and "path:/xmlrpc.php" in text
    assert "aiexplore.tech: 5 eventos" in text
    # La consulta de contexto usó el selector (zona + IP del grupo + paths de la regla)
    ctx_queries = [(sql, p) for sql, p in env.ch.queries if p.get("zone") == "zone-net"]
    assert ctx_queries
    _, params = ctx_queries[0]
    assert params["g0_0_client_ip"] == "1.2.3.4"
    assert params["s0_paths"] == ["/wp-login.php", "/xmlrpc.php"]
    assert params["ts_from"] == "2026-12-26 22:00:00" and params["ts_to"] == "2026-12-26 23:40:00"

    # Aislamiento: otro tenant no ve la campaña (404)
    env.login("client")
    assert env.client.get(f"/campaigns/{cid}").status_code == 404


def test_detalle_campana_sin_clickhouse_no_rompe(env):
    cid = _add_detected_campaign(env)
    env.ch_available = False
    env.login("admin")
    r = env.client.get(f"/campaigns/{cid}")
    assert r.status_code == 200
    assert "ClickHouse no disponible: no se pueden calcular la evidencia ni el contexto" in r.text
    assert "Resumen" in r.text and "Análisis IA" in r.text

    # Con ClickHouse pero fallo en la consulta: tampoco rompe
    env.ch_available = True
    env.ch.context_rows = None  # el fake lanzará AssertionError en la consulta de contexto
    r = env.client.get(f"/campaigns/{cid}")
    assert r.status_code == 200
    assert "No se ha podido calcular la evidencia detallada" in r.text


def test_detalle_campana_antigua_sin_selectores_sigue_funcionando(env):
    env.login("admin")
    r = env.client.get(f"/campaigns/{env.campaigns['net']}")
    assert r.status_code == 200
    assert "Campaña" in r.text and "Resumen" in r.text
    assert "No se ha podido calcular la evidencia detallada" in r.text  # fake sin filas de contexto


def test_detalle_campana_muestra_evidencia_detallada(env):
    cid = _add_detected_campaign(env)
    t0 = datetime(2026, 12, 26, 22, 0, tzinfo=timezone.utc)
    env.ch.related_rows = [("zone-aie", "1.2.3.4", 3, t0, t0 + timedelta(minutes=5))]
    env.ch.context_rows = [
        ("min(datetime) AS first_seen", [
            ("1.2.3.4", 9009, "M247", "RU", 900, t0, t0 + timedelta(minutes=20)),
        ]),
        ("SELECT rule_id", [("wp-login-bruteforce", 1270), ("managed_challenge", 4)]),
        ("ORDER BY datetime ASC", [
            (t0, "1.2.3.4", 9009, "M247", "RU", "", "/wp-login.php", "ARTEX-Scanner/1.2", 0, "block", "wp-login-bruteforce"),
            (t0 + timedelta(minutes=1), "1.2.3.4", 9009, "M247", "RU", "", "/xmlrpc.php", "ARTEX-Scanner/1.2", 0, "block", "wp-login-bruteforce"),
            (t0 + timedelta(minutes=2), "1.2.3.4", 9009, "M247", "RU", "", "/wp-login.php", "ARTEX-Scanner/1.2", 0, "block", "wp-login-bruteforce"),
        ]),
        ("SELECT uniqExact(client_ip)", [(1,)]),
        ("SELECT count()", [(1274,)]),
        ("GROUP BY client_ip", [("1.2.3.4", 900)]),
        ("GROUP BY asn", [(9009, "M247", 1, 1274)]),
        ("GROUP BY path", [("/wp-login.php", 1000), ("/xmlrpc.php", 274)]),
        ("GROUP BY user_agent", [("ARTEX-Scanner/1.2", 900), ("Go-http-client/2.0", 374)]),
        ("GROUP BY method", [("", 1274)]),
        ("GROUP BY action", [("block", 1270), ("managed_challenge", 4)]),
        ("GROUP BY country", [("RU", 1274)]),
        ("toStartOfMinute(datetime)", [(t0, 900), (t0 + timedelta(minutes=1), 374)]),
    ]
    env.login("analyst")
    r = env.client.get(f"/campaigns/{cid}")
    assert r.status_code == 200
    text = r.text
    assert "Evidencia de la campaña" in text
    # Top atacantes: IP, ASN/país/conteo, botón IoC y enlace a /events con la ventana
    assert "Top atacantes (IPs)" in text
    assert "AS9009" in text and "M247" in text and "RU" in text
    assert "/events?ip=1.2.3.4&amp;from=2026-12-26&amp;to=2026-12-26" in text
    # Rutas de ataque derivadas: secuencia temporal de paths de la IP
    assert "Rutas de ataque derivadas" in text
    assert "route-step" in text and "/wp-login.php" in text and "/xmlrpc.php" in text
    # Paths y UAs con conteos y botones IoC
    assert "Paths y User-Agents con conteos" in text
    assert "User-Agents" in text and "ARTEX-Scanner/1.2" in text and "Go-http-client/2.0" in text
    # Timeline embebido para echarts
    assert 'id="campaign-timeline-chart"' in text and 'id="campaign-timeline-data"' in text
    assert "/static/campaign_chart.js" in text and "/static/echarts.min.js" in text
    # Reglas WAF, historial 90 días y muestra de eventos crudos
    assert "Reglas WAF disparadas" in text and "wp-login-bruteforce" in text
    assert "Historial 90 días" in text and "aiexplore.tech" in text
    assert "Muestra de eventos crudos" in text
    assert 'name="type" value="path_pattern"' in text and 'name="type" value="user_agent"' in text
    assert 'name="type" value="ip"' in text and 'name="value" value="1.2.3.4"' in text
    # v0.0.0.19: sub-nav de secciones, tablas filtrables y fechas legibles
    assert 'class="campaign-nav"' in text and 'href="#analisis"' in text
    assert "/static/campaign_tables.js" in text
    assert 'data-table="ev-ips"' in text and 'data-table="ev-raw"' in text
    assert "26 dic 2026, 22:00" in text  # first_seen humanizado (filtro dtiso)
    assert "26 dic 2026, 22:02" in text  # evento crudo con segundos humanizado
    # v0.0.0.20: botones de exportación (evidencia, informe y datasets)
    assert f'export?tenant={env.tenant_a}&amp;dataset=evidencia&amp;format=json' in text
    assert f'export?tenant={env.tenant_a}&amp;dataset=ips&amp;format=csv' in text
    assert f'export?tenant={env.tenant_a}&amp;dataset=eventos&amp;format=csv' in text
    # La sección "Contexto" antigua ya no existe (fusionada en Evidencia)
    assert 'id="contexto"' not in text


def test_detalle_campana_evidencia_degrada_si_clickhouse_falla(env):
    cid = _add_detected_campaign(env)
    # Sin filas de contexto el fake lanza en la primera consulta: contexto y evidencia caen sin romper
    env.login("admin")
    r = env.client.get(f"/campaigns/{cid}")
    assert r.status_code == 200
    assert "No se ha podido calcular la evidencia detallada" in r.text
    assert "Evidencia de la campaña" in r.text  # la sección existe aunque no haya datos
    # ClickHouse caído: mensaje específico de evidencia
    env.ch_available = False
    r = env.client.get(f"/campaigns/{cid}")
    assert r.status_code == 200
    assert "ClickHouse no disponible: no se pueden calcular la evidencia ni el contexto" in r.text


def test_cli_deteccion_help_y_reglas_validas(tmp_path):
    # --help no toca red ni BD
    res = subprocess.run(
        [sys.executable, "-m", "detection.engine", "--help"],
        cwd=str(SOURCE_DIR), capture_output=True, text=True, timeout=60,
        env={**os.environ, "SIEM_ENV_FILE": str(tmp_path / "no.env"), "SQLITE_PATH": str(tmp_path / "x.db")},
    )
    assert res.returncode == 0 and "--window-hours" in res.stdout and "--dry-run" in res.stdout
