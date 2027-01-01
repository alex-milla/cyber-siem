"""Tests de Admin → Ingesta, aviso en dashboard y campos v2 en el explorador."""
from __future__ import annotations

from datetime import timedelta

import pytest
from sqlmodel import Session

from app.models import PollRun, Zone
from app.timeutils import utcnow
from ingest.fields import build_availability, write_availability
from tests.web_fakes import build_web_env, event_row


@pytest.fixture
def env(tmp_path, monkeypatch):
    e = build_web_env(tmp_path, monkeypatch)
    monkeypatch.setenv("SIEM_FIELD_AVAILABILITY_PATH", str(tmp_path / "field_availability.yaml"))
    return e


def test_admin_ingest_solo_admin_y_muestra_salud_matriz_y_alertas(env, tmp_path):
    now = utcnow()
    with Session(env.engine) as s:
        # zone-net: última pasada correcta hace 5 h -> retrasada; alerta reciente de hueco
        s.add(PollRun(zone_id="zone-net", domain="alexmilla.net", kind="poll",
                      started_at=now - timedelta(hours=5, minutes=1),
                      finished_at=now - timedelta(hours=5), events_downloaded=10,
                      events_inserted=8, events_skipped=2, max_sample_interval=2))
        s.add(PollRun(zone_id="zone-net", domain="alexmilla.net", kind="poll",
                      started_at=now - timedelta(hours=1), finished_at=now - timedelta(minutes=58),
                      events_downloaded=0, truncated=True, error="presupuesto agotado",
                      gap_detected=True, gap_from=now - timedelta(days=5), gap_to=now - timedelta(days=4)))
        s.commit()
    matrix = build_availability([{
        "zone_id": "zone-net", "domain": "alexmilla.net",
        "fields": {"clientRequestHTTPHost": "ok", "botScore": "denied"},
        "http_requests_adaptive_groups": {"host": "ok", "path": "denied"},
    }])
    write_availability(matrix, tmp_path / "field_availability.yaml")

    env.login("analyst")
    assert env.client.get("/admin/ingest").status_code == 403
    env.login("client")
    assert env.client.get("/admin/ingest").status_code == 403
    env.login("admin")
    r = env.client.get("/admin/ingest")
    assert r.status_code == 200
    assert "Ingesta" in r.text and "alexmilla.net" in r.text
    assert "retrasada" in r.text and "hueco" in r.text and "truncado" in r.text
    assert "presupuesto agotado" in r.text
    assert "clientRequestHTTPHost" in r.text and "botScore" in r.text and "denied" in r.text
    assert "http_requests_adaptive_groups" not in r.text  # se muestra el dataset legible
    assert "firewallEventsAdaptive" in r.text
    # Solo estados/avisos: nunca valores de eventos
    assert "2.2.2.2" not in r.text


def test_admin_ingest_avisa_sin_matriz(env):
    env.login("admin")
    r = env.client.get("/admin/ingest")
    assert r.status_code == 200 and "Sin entrada de matriz para esta zona" in r.text


def test_dashboard_avisa_hueco_truncamiento_por_ambito(env):
    now = utcnow()
    with Session(env.engine) as s:
        s.add(PollRun(zone_id="zone-net", domain="alexmilla.net", started_at=now - timedelta(hours=1),
                      finished_at=now - timedelta(minutes=59), gap_detected=True))
        s.commit()
    env.login("admin")
    r = env.client.get("/")
    assert "Salud de ingesta" in r.text and "alexmilla.net" in r.text and "/admin/ingest" in r.text
    # El cliente del otro tenant no ve la incidencia de zone-net
    env.login("client")
    r2 = env.client.get("/")
    assert r2.status_code == 200 and "Salud de ingesta" not in r2.text
    # Un analista del tenant sí la ve (sin enlace de admin)
    env.login("analyst")
    r3 = env.client.get("/")
    assert "Salud de ingesta" in r3.text and "alexmilla.net" in r3.text


def test_event_explorer_muestra_campos_v2_y_marca_v1_sin_dato(env):
    env.login("admin")
    r = env.client.get("/events")
    assert r.status_code == 200
    assert "sin dato (ingesta v1)" in r.text
    # Añadir un evento v2 visible
    now = utcnow()
    base = list(event_row(now, "zone-net", ip="203.0.113.9", path="/wp-login.php", action="block"))
    base[6] = "POST"   # method (v2 rellena la columna existente)
    base[8] = 200      # edgeResponseStatus
    # columnas v2 a partir del índice 12
    base[12:22] = [
        "www.alexmilla.net", "author=1&token=REDACTED", "HTTP/2", "https", 0, "firewallManaged",
        "/wp-login.php", "wp-enumeration", "browser", "",
    ]
    env.ch.event_rows.append(tuple(base))
    r2 = env.client.get("/events?ip=203.0.113.9")
    assert r2.status_code == 200
    for expected in ("www.alexmilla.net", "HTTP/2", "firewallManaged", "author=1", "wp-enumeration"):
        assert expected in r2.text
    assert "token=secreto" not in r2.text


def test_nav_y_etiqueta_ips_en_dashboard(env):
    env.login("admin")
    r = env.client.get("/")
    assert "IPs en eventos firewall hoy" in r.text
    assert 'href="/admin/ingest"' in r.text


def test_etiqueta_ips_en_eventos_firewall_en_campana_informes_y_plantillas_semanal(env):
    from pathlib import Path

    env.ch.fake_campaign_support = True
    env.login("admin")
    r_camp = env.client.get(f"/campaigns/{env.campaigns['net']}")
    assert r_camp.status_code == 200
    assert "IPs en eventos firewall" in r_camp.text and "IPs únicas" not in r_camp.text
    r_rep = env.client.get("/reports")
    assert r_rep.status_code == 200
    assert "IPs en eventos firewall" in r_rep.text and "IPs únicas" not in r_rep.text
    root = Path(__file__).resolve().parents[1]
    weekly_html = (root / "reports" / "templates" / "weekly.html.j2").read_text(encoding="utf-8")
    weekly_md = (root / "reports" / "templates" / "weekly.md.j2").read_text(encoding="utf-8")
    assert "IPs en eventos firewall" in weekly_html and "IPs únicas" not in weekly_html
    assert "IPs en eventos firewall" in weekly_md and "IPs únicas" not in weekly_md


def test_admin_ingest_muestra_error_http_agg_en_alertas_y_salud(env):
    now = utcnow()
    with Session(env.engine) as s:
        s.add(PollRun(zone_id="zone-net", domain="alexmilla.net", kind="http_agg",
                      started_at=now - timedelta(minutes=5), finished_at=now - timedelta(minutes=5),
                      error="2027-01-01: GraphQL: fallo de ayer", details_json='{"time_field":"datetime"}'))
        s.commit()
    env.login("admin")
    r = env.client.get("/admin/ingest")
    assert r.status_code == 200
    assert "error http_agg" in r.text and "fallo de ayer" in r.text
    r_dash = env.client.get("/")
    assert "Salud de ingesta" in r_dash.text and "error http_agg" in r_dash.text
