"""Tests de las vistas y APIs de la consola: eventos, stats, campañas, IoCs y usuarios."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from sqlmodel import Session, select

from app import sysinfo
from app.auth import verify_password
from app.create_admin import admin_exists, upsert_user
from app.models import Campaign, CampaignChatMessage, Ioc, PollState, User
from app.templating import fmt_dt_iso, render_markdown_safe
from tests.conftest import utc
from tests.web_fakes import build_web_env, event_row, kpis

SOURCE_DIR = Path(__file__).resolve().parent.parent


@pytest.fixture
def env(tmp_path, monkeypatch):
    return build_web_env(tmp_path, monkeypatch)


def _today_at(env, hour: int, minute: int = 0):
    from datetime import datetime, time, timezone

    return datetime.combine(env.today, time(hour, minute), tzinfo=timezone.utc)


# --------------------------------------------------------------------------- eventos (HTML)


def test_events_pagina_inicial_y_ambito(env):
    env.login("admin")
    r = env.client.get("/events")
    assert r.status_code == 200
    assert 'id="events-table"' in r.text
    assert 'hx-get="/events"' in r.text
    assert "<strong>5</strong> eventos" in r.text
    assert "1.1.1.1" in r.text and "4.4.4.4" in r.text
    assert "9.9.9.9" not in r.text  # evento de hace 40 días fuera del rango por defecto

    env.login("analyst")
    r = env.client.get("/events")
    assert r.status_code == 200
    assert "1.1.1.1" in r.text and "3.3.3.3" in r.text
    assert "4.4.4.4" not in r.text and "client.example" not in r.text
    assert "<strong>4</strong> eventos" in r.text

    env.login("client")
    r = env.client.get("/events")
    assert r.status_code == 200
    assert "4.4.4.4" in r.text and "1.1.1.1" not in r.text
    assert "<strong>1</strong> eventos" in r.text


def test_events_htmx_devuelve_solo_el_fragmento(env):
    env.login("analyst")
    r = env.client.get("/events?path=xmlrpc", headers={"HX-Request": "true"})
    assert r.status_code == 200
    assert "<!doctype html>" not in r.text.lower()
    assert "<header" not in r.text
    assert "2.2.2.2" in r.text and "1.1.1.1" not in r.text
    assert "<strong>1</strong> eventos" in r.text


def test_events_filtros_ip_path_accion_y_rango(env):
    env.login("admin")
    r = env.client.get("/events?ip=1.1.1.1")
    assert r.status_code == 200 and "<strong>2</strong> eventos" in r.text

    # IPv6 válida: sin error, sin resultados
    r = env.client.get("/events?ip=2001:db8::1")
    assert r.status_code == 200
    assert "IP introducida no es válida" not in r.text
    assert "No hay eventos" in r.text

    # IP inválida: error visible y sin consultar ClickHouse
    before = len(env.ch.queries)
    r = env.client.get("/events?ip=no-es-una-ip")
    assert r.status_code == 200
    assert "IP introducida no es válida" in r.text
    assert len(env.ch.queries) == before

    r = env.client.get("/events?path=XMLRPC")
    assert "<strong>1</strong> eventos" in r.text and "2.2.2.2" in r.text

    r = env.client.get("/events?action=managed_challenge")
    assert "<strong>1</strong> eventos" in r.text and "2.2.2.2" in r.text

    old_day = (env.today - timedelta(days=40)).isoformat()
    r = env.client.get(f"/events?from={old_day}&to={env.today.isoformat()}")
    assert r.status_code == 200
    assert "rango máximo" in r.text

    r = env.client.get(f"/events?from={old_day}&to={old_day}")
    assert r.status_code == 200 and "<strong>1</strong> eventos" in r.text and "9.9.9.9" in r.text

    # Rango de 31 días exactos: permitido
    start = (env.today - timedelta(days=30)).isoformat()
    r = env.client.get(f"/events?from={start}&to={env.today.isoformat()}")
    assert r.status_code == 200 and "rango máximo" not in r.text

    r = env.client.get(f"/events?from={env.today.isoformat()}&to={(env.today - timedelta(days=2)).isoformat()}")
    assert "no puede ser posterior" in r.text

    r = env.client.get("/events?from=ayer")
    assert "Fecha no válida" in r.text


def test_events_paginacion_y_htmx(env):
    env.login("admin")
    now = env.today
    # 60 eventos extra hoy en zone-net => 65 en total (5 existentes + 60)
    for i in range(60):
        env.ch.event_rows.append(event_row(_today_at(env, 11), "zone-net", ip=f"10.0.0.{i + 1}", path=f"/p/{i}"))
    r = env.client.get("/events")
    assert r.status_code == 200
    assert "<strong>65</strong> eventos" in r.text
    assert "página 1 de 2" in r.text
    assert "Siguiente →" in r.text and "← Anterior" not in r.text
    assert 'hx-get="/events?' in r.text and "page=2" in r.text

    r = env.client.get("/events?page=2")
    assert r.status_code == 200
    assert "página 2 de 2" in r.text
    assert "← Anterior" in r.text and "Siguiente →" not in r.text

    # Página fuera de rango: se queda en la última
    r = env.client.get("/events?page=99")
    assert r.status_code == 200 and "página 2 de 2" in r.text

    # HTMX: fragmento con enlaces de paginación que conservan filtros y ámbito
    r = env.client.get("/events?path=/p/&page=1", headers={"HX-Request": "true"})
    assert "<!doctype html>" not in r.text.lower()
    assert "page=2" in r.text and "path=%2Fp%2F" in r.text


def test_events_sin_clickhouse_y_error_de_consulta(env):
    env.login("admin")
    env.ch_available = False
    r = env.client.get("/events")
    assert r.status_code == 200 and "ClickHouse no disponible" in r.text

    r = env.client.get("/")
    assert r.status_code == 200 and "ClickHouse no disponible" in r.text
    assert kpis(r.text)["Peticiones hoy"] == "—"

    assert env.client.get("/api/events").status_code == 503
    assert env.client.get("/api/stats/daily").status_code == 503

    env.ch_available = True
    env.ch.fail = True
    r = env.client.get("/events")
    assert r.status_code == 200 and "Error al consultar los eventos" in r.text
    r = env.client.get("/")
    assert r.status_code == 200 and "No se han podido consultar los KPIs" in r.text
    assert env.client.get("/api/events").status_code == 503
    assert env.client.get("/api/stats/daily").status_code == 503


# --------------------------------------------------------------------------- API JSON


def test_api_events_json_y_ambito(env):
    env.login("admin")
    r = env.client.get("/api/events")
    assert r.status_code == 200
    data = r.json()
    assert data["total"] == 5 and data["page"] == 1 and data["pages"] == 1
    assert len(data["items"]) == 5
    first = data["items"][0]
    assert first["datetime"] == _today_at(env, 10).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert first["domain"] == "alexmilla.net"
    assert first["client_ip"] == "1.1.1.1"
    assert first["path"] == "/wp-login.php"
    assert first["action"] == "block"
    assert first["asn"] == 48090

    env.login("analyst")
    r = env.client.get("/api/events")
    data = r.json()
    assert data["total"] == 4
    assert all(item["zone_id"] != "zone-cli" for item in data["items"])

    r = env.client.get("/api/events?action=block&ip=1.1.1.1")
    assert r.json()["total"] == 2

    r = env.client.get("/api/events?page_size=2&page=2")
    data = r.json()
    assert data["total"] == 4 and data["pages"] == 2 and len(data["items"]) == 2

    env.login("admin")
    r = env.client.get("/api/events?page_size=2&page=2")
    assert r.json()["total"] == 5 and r.json()["pages"] == 3
    r = env.client.get(f"/api/events?tenant={env.tenant_b}")
    assert r.json()["total"] == 1 and r.json()["items"][0]["domain"] == "client.example"


def test_api_events_validaciones(env):
    env.login("admin")
    r = env.client.get("/api/events?from=mal")
    assert r.status_code == 400 and "detail" in r.json()
    r = env.client.get("/api/events?ip=1234")
    assert r.status_code == 400
    start = (env.today - timedelta(days=40)).isoformat()
    r = env.client.get(f"/api/events?from={start}&to={env.today.isoformat()}")
    assert r.status_code == 400
    r = env.client.get(f"/api/events?from={env.today.isoformat()}&to={start}")
    assert r.status_code == 400


def test_api_stats_daily_serie_y_totales(env):
    env.login("admin")
    r = env.client.get("/api/stats/daily?days=3")
    assert r.status_code == 200
    data = r.json()
    assert data["days"] == 3 and data["from"] == data["labels"][0]
    assert data["to"] == env.today.isoformat() and len(data["labels"]) == 3
    assert data["series"]["requests"] == [0, 1090, 1250]
    assert data["series"]["blocked"] == [0, 12, 26]
    assert data["series"]["threats"] == [0, 35, 60]
    assert data["series"]["unique_ips"] == [0, 11, 14]
    assert data["totals"]["requests"] == 2340
    assert any("daily_stats FINAL" in sql for sql, _ in env.ch.queries)

    # days por defecto = 14
    r = env.client.get("/api/stats/daily")
    assert r.json()["days"] == 14 and len(r.json()["labels"]) == 14

    # Clamp a [1, 90]
    assert env.client.get("/api/stats/daily?days=0").json()["days"] == 1
    assert env.client.get("/api/stats/daily?days=1000").json()["days"] == 90
    assert env.client.get("/api/stats/daily?days=abc").status_code == 400


# --------------------------------------------------------------------------- campañas


def test_campaigns_lista_y_filtro_estado(env):
    env.login("analyst")
    r = env.client.get("/campaigns")
    assert r.status_code == 200
    assert env.campaigns["net"] in r.text and env.campaigns["aie"] in r.text
    assert env.campaigns["cli"] not in r.text
    assert "Analizar con IA" in r.text  # botón deshabilitado (fase 4)

    r = env.client.get("/campaigns?status=confirmed")
    assert env.campaigns["aie"] in r.text and env.campaigns["net"] not in r.text

    env.login("client")
    r = env.client.get("/campaigns")
    assert env.campaigns["cli"] in r.text and env.campaigns["net"] not in r.text

    env.login("admin")
    r = env.client.get("/campaigns")
    assert all(cid in r.text for cid in env.campaigns.values())

    r = env.client.get("/campaigns?status=inventado")
    assert r.status_code == 200 and "inventado" not in r.text


def test_campaign_detail_con_analisis_y_aislamiento(env):
    env.login("analyst")
    r = env.client.get(f"/campaigns/{env.campaigns['net']}")
    assert r.status_code == 200
    assert "alexmilla.net" in r.text and "1.274" in r.text
    assert "brute_force" in r.text and "T1110" in r.text and "ARTEX" in r.text
    assert "91%" in r.text
    # narrativa Markdown renderizada de forma segura
    assert "<h4>Resumen</h4>" in r.text
    assert "<strong>fuerza bruta</strong>" in r.text
    assert "<code>/wp-login.php</code>" in r.text
    assert "<li>Bloquear ASN en el WAF</li>" in r.text
    assert "unsloth" in r.text and "qwen3-32b" in r.text

    # Campaña de otro tenant: 404
    assert env.client.get(f"/campaigns/{env.campaigns['cli']}").status_code == 404
    assert env.client.get("/campaigns/no-existe").status_code == 404

    # Sin análisis todavía
    env.login("admin")
    r = env.client.get(f"/campaigns/{env.campaigns['cli']}")
    assert r.status_code == 200 and "Sin análisis IA todavía" in r.text


def test_exports_csv_escapa_comas_comillas_y_bom():
    from app import exports

    text = exports.csv_text(
        ["col_a", "col_b"],
        [["con,coma", 'con "comillas"'], ["normal", 3], [None, "linea1\nlinea2"]],
    )
    assert text.startswith("\ufeff")
    assert '"con,coma"' in text
    assert '"con ""comillas"""' in text
    assert '"linea1\nlinea2"' in text
    # JSON de evidencia con dataset concreto mantiene las claves mínimas
    data = json.loads(exports.evidence_dataset_json("ips", {
        "campaign_id": "cmp-1", "zone": "example.com", "window": "w",
        "coverage": {"events_total": 5}, "ips": [{"ip": "1.2.3.4"}],
    }))
    assert data["ips"] == [{"ip": "1.2.3.4"}] and data["coverage"]["events_total"] == 5
    assert data["campaign_id"] == "cmp-1" and "raw_events" not in data


def test_campaign_detail_construye_la_evidencia_una_vez(env):
    """v0.0.0.18: una sola pasada de evidencia por render y «Contexto» alimentado de ella."""
    env.ch.fake_campaign_support = True
    env.ch.event_rows = [
        event_row(_today_at(env, 7), "zone-net", ip="1.2.3.4", path="/wp-login.php", action="block"),
        event_row(_today_at(env, 8), "zone-net", ip="5.6.7.8", path="/wp-admin.php", action="challenge"),
    ]
    env.login("analyst")
    r = env.client.get(f"/campaigns/{env.campaigns['net']}")
    assert r.status_code == 200
    counts = [q for q, _ in env.ch.queries if q.startswith("SELECT count() FROM siem.events")]
    assert len(counts) == 1  # antes el contexto se calculaba dos veces (contexto + evidencia)
    assert "Evidencia de la campaña" in r.text
    # v0.0.0.19: el contexto va fusionado dentro de la evidencia (sin sección propia)
    assert "Distribución: ASNs, acciones WAF, países, métodos e IoCs" in r.text
    assert 'id="contexto"' not in r.text
    assert "1.2.3.4" in r.text  # top atacantes desde la evidencia
    assert "/wp-login.php" in r.text


# --------------------------------------------------------------------------- exportación de campaña (v0.0.0.20)


def _export(env, cid, dataset, format=None, **params):
    qs = {**params}
    if format:
        qs["format"] = format
    return env.client.get(f"/campaigns/{cid}/export", params={"dataset": dataset, **qs})


def test_campaign_export_csv_y_json_con_ambito(env):
    env.ch.fake_campaign_support = True
    env.ch.event_rows = [
        event_row(_today_at(env, 7), "zone-net", ip="1.2.3.4", path="/wp-login.php", action="block"),
        event_row(_today_at(env, 8), "zone-net", ip="5.6.7.8", path="/wp-admin.php", action="challenge"),
    ]
    env.login("analyst")
    r = _export(env, env.campaigns["net"], "ips", "csv")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers.get("content-disposition", "")
    assert f'filename="{env.campaigns["net"]}_ips.csv"' in r.headers.get("content-disposition", "")
    body = r.text
    assert body.startswith("﻿")  # BOM UTF-8 para Excel
    assert "ip,asn,asn_name,country,count,first_seen,last_seen" in body
    assert "1.2.3.4" in body and "5.6.7.8" in body

    # JSON de un dataset concreto: claves mínimas + datos
    r = _export(env, env.campaigns["net"], "ips", "json")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    data = r.json()
    assert data["ips"] and data["campaign_id"] == env.campaigns["net"]
    assert "coverage" in data

    # Evidencia completa en JSON (incluye crudos y coverage)
    r = _export(env, env.campaigns["net"], "evidencia", "json")
    assert r.status_code == 200
    ev = r.json()
    assert ev["campaign_id"] == env.campaigns["net"] and ev["raw_events"] and ev["ips"]

    # Otro dataset: eventos crudos en CSV con todas las columnas
    r = _export(env, env.campaigns["net"], "eventos", "csv")
    assert r.status_code == 200
    assert "datetime,ip,asn,asn_name,country,method,path,user_agent,status,action,rule_id" in r.text

    # Sin formato: usa el primero admitido (csv)
    r = _export(env, env.campaigns["net"], "paths")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")

    # Aislamiento: un cliente de otro tenant no puede exportar la campaña
    env.login("client")
    assert _export(env, env.campaigns["net"], "ips", "csv").status_code == 404


def test_campaign_export_errores_de_parametros_y_sin_datos(env):
    env.login("admin")
    # Dataset o formato no válidos
    assert _export(env, env.campaigns["net"], "inventado", "csv").status_code == 400
    assert _export(env, env.campaigns["net"], "ips", "md").status_code == 400
    # Sin ClickHouse: 503 para datasets de evidencia
    env.ch_available = False
    r = _export(env, env.campaigns["net"], "ips", "csv")
    assert r.status_code == 503 and "ClickHouse no disponible" in r.text
    env.ch_available = True
    # Informe sin análisis: 404 con mensaje accionable
    r = _export(env, env.campaigns["cli"], "informe", "md")
    assert r.status_code == 404 and "Analizar con IA" in r.text
    # Indicadores sin extractor: 404 con mensaje accionable
    r = _export(env, env.campaigns["cli"], "indicadores", "csv")
    assert r.status_code == 404 and "Extraer indicadores" in r.text


def test_campaign_export_informe_md_y_chat_md(env):
    env.login("analyst")
    cid = env.campaigns["net"]  # tiene AiAnalysis del fixture
    r = _export(env, cid, "informe", "md")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert f'filename="{cid}_informe.md"' in r.headers.get("content-disposition", "")
    md = r.text
    assert f"# Informe de campaña {cid}" in md
    assert "alexmilla.net" in md and "**Veredicto:** brute_force" in md
    assert "## Narrativa" in md and "**fuerza bruta**" in md
    assert "- Bloquear ASN en el WAF" in md
    assert "unsloth/qwen3-32b" in md

    # JSON del informe = payload tal cual
    r = _export(env, cid, "informe", "json")
    assert r.status_code == 200 and r.json()["verdict"] == "brute_force"

    # HTML autónomo del informe (se abre en el navegador, CSS inline, sin recursos externos)
    r = _export(env, cid, "informe", "html")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    assert "inline" in r.headers.get("content-disposition", "")
    html_text = r.text
    assert "<!doctype html>" in html_text and "Informe de campaña" in html_text
    assert "brute_force" in html_text and "T1110" in html_text
    assert "<h2>Narrativa</h2>" in html_text and "fuerza bruta" in html_text
    assert "<h2>Acciones recomendadas</h2>" in html_text
    assert "<script" not in html_text and "https://" not in html_text  # sin JS ni recursos externos

    # PDF: sin weasyprint en el venv de desarrollo debe degradar a 503 accionable
    r = _export(env, cid, "informe", "pdf")
    assert r.status_code == 503 and "PDF no disponible" in r.text

    # Chat vacío: transcripción con nota (200)
    r = _export(env, cid, "chat", "md")
    assert r.status_code == 200 and "todavía no hay preguntas" in r.text

    # Con mensajes: transcripción con autor, contenido y correcciones
    with Session(env.engine) as s:
        s.add(CampaignChatMessage(campaign_id=cid, role="user", author_username="analyst",
                                  content="¿Qué IPs participaron?", created_at=_today_at(env, 9)))
        s.commit()
    r = _export(env, cid, "chat", "md")
    assert r.status_code == 200
    assert "¿Qué IPs participaron?" in r.text and "### #1" in r.text and "analyst" in r.text


def test_campaign_cambio_de_estado_y_permisos(env):
    cid = env.campaigns["net"]
    env.login("client")
    r = env.client.post(f"/campaigns/{cid}/status", data={"status": "confirmed"})
    assert r.status_code == 403

    env.login("analyst")
    # No puede tocar campañas de otro tenant
    assert env.client.post(f"/campaigns/{env.campaigns['cli']}/status", data={"status": "confirmed"}).status_code == 404
    # Estado no permitido manualmente
    for bad in ("analyzed", "inventado", ""):
        assert env.client.post(f"/campaigns/{cid}/status", data={"status": bad}).status_code == 400

    r = env.client.post(f"/campaigns/{cid}/status", data={"status": "confirmed"})
    assert r.status_code == 303 and r.headers["location"].startswith(f"/campaigns/{cid}")
    with Session(env.engine) as s:
        assert s.get(Campaign, cid).status == "confirmed"

    r = env.client.post(f"/campaigns/{cid}/status", data={"status": "false_positive"})
    assert r.status_code == 303
    with Session(env.engine) as s:
        assert s.get(Campaign, cid).status == "false_positive"

    r = env.client.post(f"/campaigns/{cid}/status", data={"status": "new"})
    assert r.status_code == 303
    with Session(env.engine) as s:
        assert s.get(Campaign, cid).status == "new"


# --------------------------------------------------------------------------- IoCs


def test_iocs_crear_listar_filtrar_y_eliminar(env):
    env.login("analyst")
    r = env.client.get("/iocs")
    assert r.status_code == 200 and "No hay IoCs" in r.text

    r = env.client.post("/iocs", data={"type": "ip", "value": "1.2.3.4", "source": "manual"})
    assert r.status_code == 303 and r.headers["location"] == "/iocs?ok=created"
    r = env.client.post("/iocs", data={"type": "domain", "value": "malo.example", "source": "tweetfeed"})
    assert r.status_code == 303
    # IPv6 se normaliza
    r = env.client.post("/iocs", data={"type": "ip", "value": "2001:0db8::0001", "source": "manual"})
    assert r.status_code == 303

    r = env.client.get("/iocs?ok=created")
    assert "IoC creado correctamente" in r.text
    assert "1.2.3.4" in r.text and "malo.example" in r.text and "2001:db8::1" in r.text

    r = env.client.get("/iocs?type=ip&q=1.2.3")
    assert "1.2.3.4" in r.text and "malo.example" not in r.text and "2001:db8::1" not in r.text

    with Session(env.engine) as s:
        iocs = s.exec(select(Ioc).order_by(Ioc.id)).all()
        assert [(i.type, i.value, i.source) for i in iocs] == [
            ("ip", "1.2.3.4", "manual"),
            ("domain", "malo.example", "tweetfeed"),
            ("ip", "2001:db8::1", "manual"),
        ]
        ip_id = iocs[0].id

    r = env.client.post(f"/iocs/{ip_id}/delete")
    assert r.status_code == 303 and r.headers["location"] == "/iocs?ok=deleted"
    r = env.client.get("/iocs?ok=deleted")
    assert "IoC eliminado" in r.text
    assert '<td class="mono path">1.2.3.4</td>' not in r.text
    assert '<td class="mono path">malo.example</td>' in r.text
    assert env.client.post("/iocs/99999/delete").status_code == 404


def test_iocs_validaciones_y_duplicados(env):
    env.login("admin")
    r = env.client.post("/iocs", data={"type": "ip", "value": "1.2.3.4", "source": "manual"})
    assert r.status_code == 303

    # Duplicado (mismo tipo, valor y fuente)
    r = env.client.post("/iocs", data={"type": "ip", "value": "1.2.3.4", "source": "manual"})
    assert r.status_code == 400 and "ya existe" in r.text
    # Misma IP con otra fuente: permitido
    r = env.client.post("/iocs", data={"type": "ip", "value": "1.2.3.4", "source": "artex"})
    assert r.status_code == 303

    for payload, expected in [
        ({"type": "mac", "value": "aa:bb", "source": "manual"}, "Tipo de IoC no válido"),
        ({"type": "ip", "value": "   ", "source": "manual"}, "no puede estar vacío"),
        ({"type": "ip", "value": "no-es-ip", "source": "manual"}, "no es una IP válida"),
        ({"type": "domain", "value": "x.example", "source": "rara"}, "Fuente de IoC no válida"),
    ]:
        r = env.client.post("/iocs", data=payload)
        assert r.status_code == 400 and expected in r.text, payload

    with Session(env.engine) as s:
        assert len(s.exec(select(Ioc)).all()) == 2


# --------------------------------------------------------------------------- usuarios (admin)


def test_users_listar_crear_y_validaciones(env):
    env.login("admin")
    r = env.client.get("/admin/users")
    assert r.status_code == 200
    for name in ("admin", "analyst", "client", "alex-proyectos", "cliente-x"):
        assert name in r.text

    r = env.client.post(
        "/admin/users",
        data={"username": "nuevo", "password": "otraclave1", "role": "analyst", "tenant_id": str(env.tenant_a)},
    )
    assert r.status_code == 303 and r.headers["location"] == "/admin/users?ok=created"
    with Session(env.engine) as s:
        u = s.exec(select(User).where(User.username == "nuevo")).one()
        assert u.role == "analyst" and u.tenant_id == env.tenant_a
        assert verify_password(u, "otraclave1")

    # admin ignora tenant_id
    r = env.client.post(
        "/admin/users",
        data={"username": "root2", "password": "otraclave2", "role": "admin", "tenant_id": str(env.tenant_b)},
    )
    assert r.status_code == 303
    with Session(env.engine) as s:
        assert s.exec(select(User).where(User.username == "root2")).one().tenant_id is None

    cases = [
        ({"username": "nuevo", "password": "otraclave1", "role": "client", "tenant_id": str(env.tenant_a)}, "Ya existe"),
        ({"username": "ab", "password": "otraclave1", "role": "admin"}, "Usuario no válido"),
        ({"username": "con espacio", "password": "otraclave1", "role": "admin"}, "Usuario no válido"),
        ({"username": "otro1", "password": "corta", "role": "admin"}, "al menos 8"),
        ({"username": "otro2", "password": "x" * 80, "role": "admin"}, "72 bytes"),
        ({"username": "otro3", "password": "otraclave1", "role": "root"}, "Rol no válido"),
        ({"username": "otro4", "password": "otraclave1", "role": "client"}, "tenant válido"),
        ({"username": "otro5", "password": "otraclave1", "role": "client", "tenant_id": "9999"}, "tenant válido"),
    ]
    for payload, expected in cases:
        r = env.client.post("/admin/users", data=payload)
        assert r.status_code == 400 and expected in r.text, payload

    # El usuario nuevo puede iniciar sesión y solo ve su tenant
    env.login("nuevo", "otraclave1")
    r = env.client.get("/")
    assert r.status_code == 200
    assert "nuevo" in r.text  # nombre en la barra
    assert "Analista" in r.text
    assert kpis(r.text)["Peticiones hoy"] == "1.200"
    assert "cliente-x" not in r.text


def test_users_reset_password_y_delete(env):
    env.login("admin")
    uid = env.users["client"]
    r = env.client.post(f"/admin/users/{uid}/password", data={"password": "nuevaclav3"})
    assert r.status_code == 303 and r.headers["location"] == "/admin/users?ok=password"
    with Session(env.engine) as s:
        assert verify_password(s.get(User, uid), "nuevaclav3")
    r = env.client.post(f"/admin/users/{uid}/password", data={"password": "corta"})
    assert r.status_code == 400 and "al menos 8" in r.text

    # No puede eliminarse a sí mismo
    r = env.client.post(f"/admin/users/{env.users['admin']}/delete")
    assert r.status_code == 400

    # Crear y eliminar un usuario temporal
    env.client.post(
        "/admin/users",
        data={"username": "temporal", "password": "otraclave1", "role": "client", "tenant_id": str(env.tenant_b)},
    )
    with Session(env.engine) as s:
        tmp = s.exec(select(User).where(User.username == "temporal")).one()
        tmp_id = tmp.id
    r = env.client.post(f"/admin/users/{tmp_id}/delete")
    assert r.status_code == 303 and r.headers["location"] == "/admin/users?ok=deleted"
    with Session(env.engine) as s:
        assert s.get(User, tmp_id) is None
    assert env.client.post("/admin/users/99999/delete").status_code == 404
    assert env.client.post("/admin/users/99999/password", data={"password": "otraclave1"}).status_code == 404


# --------------------------------------------------------------------------- utilidades


def test_render_markdown_safe_escapa_html():
    out = str(render_markdown_safe(
        "## Título\nTexto con <script>alert(1)</script> y **negrita** y `codigo`.\n\n- uno\n- dos\n\n1. primero\n2. segundo"
    ))
    assert "<script>" not in out and "&lt;script&gt;" in out
    assert "<h4>Título</h4>" in out
    assert "<strong>negrita</strong>" in out and "<code>codigo</code>" in out
    assert "<ul><li>uno</li><li>dos</li></ul>" in out
    assert "<ol><li>primero</li><li>segundo</li></ol>" in out
    assert str(render_markdown_safe(None)) == ""
    assert "<img" not in str(render_markdown_safe("![x](https://evil.example/x.png)"))
    assert "<a " not in str(render_markdown_safe("[x](https://evil.example)"))


def test_fmt_dt_iso_formatea_fechas_crudas_de_evidencia():
    # ISO con Z y segundos (ClickHouse) -> legible en pantalla
    assert fmt_dt_iso("2026-12-26T22:04:37Z") == "26 dic 2026, 22:04"
    assert fmt_dt_iso("2026-12-26T22:04:37Z", with_seconds=True) == "26 dic 2026, 22:04:37"
    # ISO con espacio, sin segundos
    assert fmt_dt_iso("2026-12-26 22:04") == "26 dic 2026, 22:04"
    assert fmt_dt_iso("2026-01-02T00:00:00Z") == "02 ene 2026, 00:00"
    # Vacío y valores no ISO se respetan
    assert fmt_dt_iso("") == "—" and fmt_dt_iso(None) == "—"
    assert fmt_dt_iso("no-fecha") == "no-fecha"
    assert fmt_dt_iso("13/13/2026T99:00:00Z") == "13/13/2026T99:00:00Z"


def test_create_admin_upsert_user(env):
    with Session(env.engine) as s:
        user, created = upsert_user(s, "jefe", "clavebuena1", "admin")
        assert created is True and user.role == "admin" and user.tenant_id is None
        assert verify_password(user, "clavebuena1")

        user2, created2 = upsert_user(s, "cliente2", "clavebuena2", "client", "cliente-x")
        assert created2 is True and user2.tenant_id == env.tenant_b

        # Actualizar un usuario existente (contraseña y rol)
        user3, created3 = upsert_user(s, "jefe", "clavebuena3", "analyst", "alex-proyectos")
        assert created3 is False and user3.id == user.id
        assert user3.role == "analyst" and user3.tenant_id == env.tenant_a
        assert verify_password(user3, "clavebuena3")

        for args, expected in [
            (("ab", "clavebuena1", "admin", None), "Nombre de usuario no válido"),
            (("con espacio", "clavebuena1", "admin", None), "Nombre de usuario no válido"),
            (("xxx", "clavebuena1", "client", None), "--tenant"),
            (("yyy", "clavebuena1", "client", "no-existe"), "no existe"),
            (("zzz", "corta", "admin", None), "al menos 8"),
            (("www", "clavebuena1", "root", None), "Rol no válido"),
        ]:
            with pytest.raises(ValueError, match=expected):
                upsert_user(s, *args)
        assert admin_exists() is True


def test_dashboard_muestra_ultima_ingesta(env):
    env.login("analyst")
    with Session(env.engine) as s:
        s.merge(PollState(zone_id="zone-net", last_ts=utc(2026, 12, 27, 12, 0, 0)))
        s.commit()
    r = env.client.get("/")
    assert r.status_code == 200
    assert "2026-12-27 12:00:00 UTC" in r.text
    assert "alexmilla.net" in r.text


# --------------------------------------------------------------------------- dominio/tenant visible


def test_events_distingue_dominio_tenant_y_color(env):
    env.login("admin")
    r = env.client.get("/events")
    assert r.status_code == 200
    # Cada fila muestra dominio + tenant propietario y un punto de color por dominio
    assert '<span class="dom-dot dom-c' in r.text
    assert "<strong>alexmilla.net</strong>" in r.text
    assert "<strong>client.example</strong>" in r.text
    assert '<div class="small muted">alex-proyectos</div>' in r.text
    assert '<div class="small muted">cliente-x</div>' in r.text
    # Cabecera con el ámbito activo y selector de dominio dentro de los filtros
    assert "Mostrando todos los dominios (3)" in r.text
    assert '<select name="zone">' in r.text
    assert ">aiexplore.tech</option>" in r.text

    # Filtro de dominio en la propia barra de filtros (con HTMX)
    r = env.client.get("/events?zone=zone-aie", headers={"HX-Request": "true"})
    assert r.status_code == 200
    assert "3.3.3.3" in r.text and "1.1.1.1" not in r.text
    assert "Mostrando solo" not in r.text  # es el fragmento, sin cabecera

    r = env.client.get("/events?zone=zone-aie")
    assert "Mostrando solo <strong>aiexplore.tech</strong>" in r.text
    assert "3.3.3.3" in r.text and "1.1.1.1" not in r.text
    # El filtro de dominio conserva la selección al pintar el desplegable
    assert 'value="zone-aie" selected' in r.text

    env.login("analyst")
    r = env.client.get("/events")
    assert "alexmilla.net" in r.text and "aiexplore.tech" in r.text
    assert '<div class="small muted">alex-proyectos</div>' in r.text
    assert "cliente-x" not in r.text and "client.example" not in r.text
    assert "Mostrando todos los dominios de <strong>alex-proyectos</strong>" in r.text
    assert 'value="zone-cli"' not in r.text
    assert '<input type="hidden" name="tenant" value="%d">' % env.tenant_a in r.text

    # El analista no puede saltar a otro tenant/dominio por query string
    r = env.client.get(f"/events?tenant={env.tenant_b}&zone=zone-cli")
    assert "4.4.4.4" not in r.text and "client.example" not in r.text
    assert "1.1.1.1" in r.text


def test_campaigns_y_detalle_muestran_dominio_y_tenant(env):
    env.login("admin")
    r = env.client.get("/campaigns")
    assert r.status_code == 200
    assert '<span class="dom-dot dom-c' in r.text
    assert '<div class="small muted">alex-proyectos</div>' in r.text
    assert '<div class="small muted">cliente-x</div>' in r.text

    r = env.client.get(f"/campaigns/{env.campaigns['net']}?tenant={env.tenant_a}")
    assert r.status_code == 200
    assert "alexmilla.net" in r.text and "alex-proyectos" in r.text
    assert '<span class="dom-dot dom-c' in r.text


# --------------------------------------------------------------------------- ocupación de disco


def test_admin_system_disco_y_permisos(env):
    env.login("admin")
    r = env.client.get("/admin/system")
    assert r.status_code == 200
    assert "Sistema de ficheros" in r.text
    assert "SQLite (metadatos)" in r.text and "web-test.db" in r.text
    assert "ClickHouse (base" in r.text
    assert "events" in r.text and "daily_stats" in r.text
    assert "2.4 MiB" in r.text  # 2_500_000 bytes en binario
    assert "Journal de systemd" in r.text
    assert "90 días" in r.text
    # Si ClickHouse no responde, la página sigue funcionando
    sysinfo.clear_cache()
    env.ch.fail = True
    r = env.client.get("/admin/system")
    assert r.status_code == 200 and "ClickHouse no disponible" in r.text
    env.ch.fail = False
    sysinfo.clear_cache()

    # Tarjeta de almacenamiento en el dashboard solo para admin
    r = env.client.get("/")
    assert "Almacenamiento del LXC" in r.text and 'href="/admin/system"' in r.text

    for username in ("analyst", "client"):
        env.login(username)
        assert env.client.get("/admin/system").status_code == 403
        r = env.client.get("/")
        assert r.status_code == 200 and "Almacenamiento del LXC" not in r.text
        assert 'href="/admin/system"' not in r.text


def test_sysinfo_collect_y_cache(env, tmp_path):
    sysinfo.clear_cache()
    base = tmp_path / "base"
    base.mkdir()
    (base / "app.txt").write_bytes(b"x" * 100)
    data = base / "data"
    data.mkdir()
    (data / "ignored.bin").write_bytes(b"y" * 1000)

    info = sysinfo.collect_disk_info(env.ch, base_dir=base, use_cache=False)
    fs = info["fs"]
    assert fs["path"] == str(base)
    assert fs["total"] > 0 and fs["used"] > 0 and 0 <= fs["percent"] <= 100
    assert fs["level"] in ("ok", "warn", "crit")
    names = [f["name"] for f in info["sqlite"]["files"]]
    assert names[0] == "web-test.db"
    assert set(names) <= {"web-test.db", "web-test.db-wal", "web-test.db-shm"}
    assert info["sqlite"]["total"] == sum(f["bytes"] for f in info["sqlite"]["files"]) > 0
    assert info["clickhouse"]["available"] is True
    assert info["clickhouse"]["total_bytes"] == 2_540_000
    assert info["clickhouse"]["tables"][0] == {"table": "events", "bytes": 2_500_000, "rows": 1234, "parts": 3}
    # Tamaño de la app: todo el directorio base (la BD de test vive fuera de base/)
    assert info["app"]["bytes"] == 1100
    assert "journal" in info["logs"]

    # Sin ClickHouse o con ClickHouse caído: disponible=False, sin excepción
    assert sysinfo.collect_disk_info(None, base_dir=base, use_cache=False)["clickhouse"]["available"] is False
    env.ch.fail = True
    assert sysinfo.collect_disk_info(env.ch, base_dir=base, use_cache=False)["clickhouse"]["available"] is False
    env.ch.fail = False

    # Caché: la segunda llamada devuelve lo mismo aunque cambien los datos
    sysinfo.clear_cache()
    first = sysinfo.collect_disk_info(env.ch, base_dir=base)
    env.ch.ch_parts_rows = []
    second = sysinfo.collect_disk_info(env.ch, base_dir=base)
    assert second is first
    sysinfo.clear_cache()
    third = sysinfo.collect_disk_info(env.ch, base_dir=base)
    assert third["clickhouse"]["tables"] == []


# --------------------------------------------------------------------------- create_admin CLI


def _run_create_admin(tmp_path: Path, *args: str, stdin: str | None = None):
    env_vars = dict(os.environ)
    env_vars["SQLITE_PATH"] = str(tmp_path / "cli.db")
    env_vars["SIEM_ENV_FILE"] = str(tmp_path / "no-existe.env")
    return subprocess.run(
        [sys.executable, str(SOURCE_DIR / "app" / "create_admin.py"), *args],
        input=stdin,
        text=True,
        capture_output=True,
        env=env_vars,
        cwd=str(tmp_path),
        timeout=60,
    )


def test_create_admin_cli_password_stdin_y_check_admin(tmp_path):
    # Sin admin todavía
    assert _run_create_admin(tmp_path, "--check-admin").returncode == 1

    r = _run_create_admin(tmp_path, "--username", "jefecli", "--password-stdin", stdin="clavebuena1\n")
    assert r.returncode == 0 and "Usuario creado: jefecli (rol admin)" in r.stdout
    assert _run_create_admin(tmp_path, "--check-admin").returncode == 0

    # Reejecutar con el mismo usuario actualiza la contraseña (upsert)
    r = _run_create_admin(tmp_path, "--username", "jefecli", "--password-stdin", stdin="otraclave2\n")
    assert r.returncode == 0 and "Usuario actualizado: jefecli" in r.stdout

    r = _run_create_admin(tmp_path, "--username", "otro", "--password-stdin", stdin="corta\n")
    assert r.returncode == 1 and "al menos 8" in r.stderr
    r = _run_create_admin(tmp_path, "--username", "ab", "--password-stdin", stdin="clavebuena1\n")
    assert r.returncode == 1 and "Nombre de usuario no válido" in r.stderr

    # El hash guardado corresponde a la última contraseña
    from sqlmodel import Session as _Session

    from app.db import get_engine as _get_engine
    from app.models import User as _User

    with _Session(_get_engine(tmp_path / "cli.db")) as s:
        u = s.exec(select(_User).where(_User.username == "jefecli")).one()
        assert verify_password(u, "otraclave2") and not verify_password(u, "clavebuena1")
