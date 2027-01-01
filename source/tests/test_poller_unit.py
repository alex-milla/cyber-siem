"""Tests unitarios de la ingesta: normalización, cliente Cloudflare, retención y esquema."""
from __future__ import annotations

import json
from datetime import timedelta

import httpx
import pytest

from app.timeutils import ch_param, ensure_utc, iso_z
from ingest import cf_poller
from ingest.cf_poller import (
    DAILY_STATS_COLUMNS,
    EVENTS_COLUMNS,
    CloudflareApi,
    CloudflareApiError,
    apply_retention,
    check_schema,
    normalize,
)
from tests.conftest import FakeClickHouse, make_event, parse_dt, utc


# --------------------------------------------------------------------------- normalize

def test_normalize_mapea_todos_los_campos():
    ev = {
        "action": "block",
        "clientASNDescription": "TECHOFF SRV LIMITED",
        "clientAsn": "48090",
        "clientCountryName": "NL",
        "clientIp": "93.123.109.165",
        "clientRequestPath": "/wp-config.php.bak",
        "datetime": "2026-12-25T00:07:26Z",
        "rayName": "a6f39b06e9830d4a",
        "ruleId": "9ce4e284ff2a486aaa37d642bff5a079",
        "source": "firewallManaged",
        "userAgent": "Mozilla/5.0",
    }
    row = normalize(ev, tenant_id=7, zone_id="zone-1")
    assert len(row) == len(EVENTS_COLUMNS)
    d = dict(zip(EVENTS_COLUMNS, row))
    assert d["source"] == "firewallManaged"
    assert d["host"] == "" and d["query_redacted"] == "" and d["query_hash"] == ""
    assert d["path_category"] == "backup" and d["path_template"] == "/wp-config.php.bak"
    assert d["ua_family"] == "browser" and d["ip_prefix"] == "93.123.109.0/24"
    assert len(d["event_hash"]) == 40 and d["event_hash"] != ""
    assert d["tenant_id"] == 7
    assert d["zone_id"] == "zone-1"
    assert d["datetime"] == utc(2026, 12, 25, 0, 7, 26)
    assert d["datetime"].tzinfo is not None
    assert d["event_type"] == 1  # firewall
    assert d["client_ip"] == "93.123.109.165"
    assert d["asn"] == 48090
    assert d["asn_name"] == "TECHOFF SRV LIMITED"
    assert d["country"] == "NL"
    assert d["method"] == ""
    assert d["path"] == "/wp-config.php.bak"
    assert d["user_agent"] == "Mozilla/5.0"
    assert d["status"] == 0
    assert d["action"] == "block"
    assert d["rule_id"] == "9ce4e284ff2a486aaa37d642bff5a079"
    assert d["cf_ray"] == "a6f39b06e9830d4a"


def test_normalize_ipv6_y_campos_ausentes():
    ev = {
        "datetime": "2026-12-27T10:00:00Z",
        "clientIp": "2a06:98c0:3600::103",
        "clientAsn": None,
        "clientCountryName": "",
        "rayName": "ffff000011112222",
    }
    d = dict(zip(EVENTS_COLUMNS, normalize(ev, 1, "z")))
    assert d["client_ip"] == "2a06:98c0:3600::103"
    assert d["asn"] == 0
    assert d["country"] == "XX"
    assert d["action"] == "" and d["path"] == "" and d["user_agent"] == ""
    assert d["cf_ray"] == "ffff000011112222"


def test_normalize_country_se_recorta_a_dos_letras():
    ev = make_event(utc(2026, 12, 27), clientCountryName="esp")
    d = dict(zip(EVENTS_COLUMNS, normalize(ev, 1, "z")))
    assert d["country"] == "ES"


def test_timeutils_formatos():
    dt = utc(2026, 12, 27, 14, 1, 13, 123456)
    assert iso_z(dt) == "2026-12-27T14:01:13Z"
    assert ch_param(dt) == "2026-12-27 14:01:13"
    from datetime import datetime
    assert ensure_utc(datetime(2026, 1, 1)) == utc(2026, 1, 1)


# --------------------------------------------------------------------------- CloudflareApi

def _client_with(api: CloudflareApi, handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_list_zones_pagina_y_reintenta():
    calls: list[httpx.Request] = []
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        page = int(request.url.params.get("page", "1"))
        if len(calls) == 1:
            return httpx.Response(500, json={"success": False})
        if page == 1:
            return httpx.Response(200, json={
                "success": True,
                "result": [{"id": "z1", "name": "uno.net"}],
                "result_info": {"page": 1, "total_pages": 2},
            })
        return httpx.Response(200, json={
            "success": True,
            "result": [{"id": "z2", "name": "dos.net"}],
            "result_info": {"page": 2, "total_pages": 2},
        })

    api = CloudflareApi("token", attempts=3, backoff_base=0, sleep=sleeps.append)
    api._client = _client_with(api, handler)
    api._owns_client = True
    try:
        zones = api.list_zones()
    finally:
        api.close()
    assert [z["id"] for z in zones] == ["z1", "z2"]
    assert len(calls) == 3  # 500 + página 1 + página 2
    assert len(sleeps) == 1
    assert calls[0].headers["Authorization"] == "Bearer token"


def test_list_zones_success_false_lanza_error():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"success": False, "errors": [{"message": "Invalid token"}]})

    api = CloudflareApi("token", attempts=1)
    api._client = _client_with(api, handler)
    with pytest.raises(CloudflareApiError, match="Invalid token"):
        api.list_zones()


def test_list_zones_reintenta_errores_de_transporte():
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise httpx.ConnectError("sin red")
        return httpx.Response(200, json={"success": True, "result": [], "result_info": {}})

    api = CloudflareApi("token", attempts=2, backoff_base=0, sleep=lambda _: None)
    api._client = _client_with(api, handler)
    assert api.list_zones() == []
    assert attempts["n"] == 2


def test_graphql_errors_se_convierten_en_excepcion():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "data": None,
            "errors": [{"message": 'unknown field "clientRequestHost"'}],
        })

    api = CloudflareApi("token", attempts=1)
    api._client = _client_with(api, handler)
    with pytest.raises(CloudflareApiError, match="unknown field"):
        api.fetch_firewall("z1", utc(2026, 12, 27), utc(2026, 12, 28), 10)


def test_token_vacio_o_placeholder_es_invalido():
    with pytest.raises(ValueError):
        CloudflareApi("")
    with pytest.raises(ValueError):
        CloudflareApi("change_me")


def _graphql_events_api(events: list[dict], limit_default: int = 1000, calls: list | None = None,
                        same_ts_guard: bool = False) -> CloudflareApi:
    """API GraphQL falsa que pagina firewallEventsAdaptive como Cloudflare (geq + limit)."""
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        variables = body["variables"]
        if calls is not None:
            calls.append(variables)
        since = parse_dt(variables["since"])
        until = parse_dt(variables["until"])
        limit = int(variables["limit"])
        matching = [e for e in events if since <= parse_dt(e["datetime"]) < until]
        page = matching[:limit]
        return httpx.Response(200, json={
            "data": {"viewer": {"zones": [{"firewallEventsAdaptive": page}]}},
            "errors": None,
        })

    api = CloudflareApi("token", attempts=1)
    api._client = httpx.Client(transport=httpx.MockTransport(handler))
    return api


def test_fetch_firewall_pagina_sin_duplicar_en_el_borde():
    base = utc(2026, 12, 27, 10, 0, 0)
    events = [make_event(base + timedelta(seconds=i), ray=f"ray{i}") for i in range(5)]
    calls: list = []
    api = _graphql_events_api(events, calls=calls)
    result = api.fetch_firewall_detailed("z1", base, base + timedelta(hours=1), limit=2)
    rows = result.rows
    assert sorted(r["rayName"] for r in rows) == ["ray0", "ray1", "ray2", "ray3", "ray4"]
    assert result.truncated is False
    assert len(calls) > 1
    assert all(c["since"].endswith("Z") and c["until"].endswith("Z") for c in calls)


def test_fetch_firewall_corta_si_no_avanza_el_cursor():
    base = utc(2026, 12, 27, 10, 0, 0)
    # >limit eventos en el mismo segundo sin soporte real de cursor compuesto:
    # se marca truncamiento explícito y no se entra en bucle.
    events = [make_event(base, ray=f"ray{i}") for i in range(5)]
    calls: list = []
    api = _graphql_events_api(events, calls=calls)
    result = api.fetch_firewall_detailed("z1", base, base + timedelta(hours=1), limit=2)
    assert len(result.rows) == 2
    assert result.truncated is True and result.warnings
    assert len(calls) >= 2


def test_fetch_firewall_fuera_de_ventana_no_devuelve_nada():
    base = utc(2026, 12, 27, 10, 0, 0)
    events = [make_event(base - timedelta(hours=2), ray="viejo")]
    api = _graphql_events_api(events)
    assert api.fetch_firewall("z1", base, base + timedelta(hours=1), limit=10) == []


def test_fetch_http_requests():
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert "httpRequestsAdaptiveGroups" in body["query"]
        return httpx.Response(200, json={
            "data": {"viewer": {"zones": [{"httpRequestsAdaptiveGroups": [{"count": 18501}]}]}},
            "errors": None,
        })

    api = CloudflareApi("token", attempts=1)
    api._client = httpx.Client(transport=httpx.MockTransport(handler))
    assert api.fetch_http_requests("z1", utc(2026, 12, 26), utc(2026, 12, 27)) == 18501

    def empty_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": {"viewer": {"zones": [{"httpRequestsAdaptiveGroups": []}]}}})

    api2 = CloudflareApi("token", attempts=1)
    api2._client = httpx.Client(transport=httpx.MockTransport(empty_handler))
    assert api2.fetch_http_requests("z1", utc(2026, 12, 26), utc(2026, 12, 27)) == 0


# --------------------------------------------------------------------------- esquema / retención

def test_check_schema_ok_y_error_claro():
    ch = FakeClickHouse()
    check_schema(ch)
    assert any("SELECT 1 FROM siem.events" in q for q, _ in ch.queries)
    assert any("SELECT 1 FROM siem.daily_stats" in q for q, _ in ch.queries)

    ch.fail_on_schema = True
    with pytest.raises(RuntimeError, match="init_clickhouse.sql"):
        check_schema(ch)


def test_apply_retention_no_toca_si_coincide():
    ch = FakeClickHouse()  # DDL con toIntervalDay(90)
    apply_retention(ch, {"general": {"retention_raw_days": 90}})
    assert ch.commands == []
    ch2 = FakeClickHouse()
    ch2.ddl = "CREATE TABLE siem.events (...) TTL toDateTime(datetime) + INTERVAL 90 DAY"
    apply_retention(ch2, {"general": {"retention_raw_days": 90}})
    assert ch2.commands == []


def test_apply_retention_modifica_ttl_si_no_coincide():
    ch = FakeClickHouse()
    apply_retention(ch, {"general": {"retention_raw_days": 30}})
    assert ch.commands == [
        "ALTER TABLE siem.events MODIFY TTL toDateTime(datetime) + INTERVAL 30 DAY"
    ]


def test_apply_retention_rechaza_valor_invalido():
    with pytest.raises(ValueError):
        apply_retention(FakeClickHouse(), {"general": {"retention_raw_days": 0}})


def test_columnas_daily_stats():
    assert DAILY_STATS_COLUMNS == [
        "day", "tenant_id", "zone_id", "requests", "blocked", "unique_ips", "threats",
        "challenged", "updated_at",
    ]


def test_main_sin_token_devuelve_2(monkeypatch, tmp_path):
    monkeypatch.delenv("CF_API_TOKEN", raising=False)
    monkeypatch.setenv("SIEM_ENV_FILE", str(tmp_path / "no-existe.env"))
    assert cf_poller.main([]) == 2
