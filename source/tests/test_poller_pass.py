"""Tests de la pasada completa del poller con SQLite temporal y dobles en memoria."""
from __future__ import annotations

from datetime import date, timedelta

from sqlmodel import Session, select

from app.models import PollState, Tenant, Zone
from ingest.cf_poller import DAILY_STATS_COLUMNS, EVENTS_COLUMNS, run_pass
from tests.conftest import FakeClickHouse, FakeCloudflareApi, make_event, utc

NOW = utc(2026, 12, 27, 12, 0, 0)
ZONES = [
    {"id": "zone-net", "name": "alexmilla.net"},
    {"id": "zone-cli", "name": "client.example"},
]


def _base_api() -> FakeCloudflareApi:
    api = FakeCloudflareApi(ZONES)
    api.firewall["zone-net"] = [
        make_event(NOW - timedelta(hours=2), ip="1.1.1.1", ray="n1", action="block"),
        make_event(NOW - timedelta(hours=1), ip="2.2.2.2", ray="n2", action="managed_challenge"),
        make_event(NOW - timedelta(minutes=3), ip="2001:db8::1", ray="n3", action="block"),
    ]
    api.firewall["zone-cli"] = [
        make_event(NOW - timedelta(minutes=30), ip="3.3.3.3", ray="c1", action="block"),
    ]
    api.http_requests = {
        ("zone-net", date(2026, 12, 27)): 18501,
        ("zone-net", date(2026, 12, 26)): 100,
        ("zone-cli", date(2026, 12, 27)): 5,
        ("zone-cli", date(2026, 12, 26)): 6,
    }
    return api


def _stats_rows(session):
    t_net = session.exec(select(Tenant).where(Tenant.name == "alex-proyectos")).one().id
    t_cli = session.exec(select(Tenant).where(Tenant.name == "cliente-x")).one().id
    return t_net, t_cli


def test_primera_pasada_ingesta_eventos_checkpoints_y_stats(session, cfg):
    api = _base_api()
    ch = FakeClickHouse()

    summary = run_pass(cfg, api=api, ch=ch, session=session, now=NOW)

    # Resumen
    assert summary["zones_ok"] == 2 and summary["zones_failed"] == 0
    assert summary["events_fetched"] == 4
    assert summary["events_inserted"] == 4
    assert summary["events_skipped"] == 0
    assert summary["stats_rows"] == 4 and summary["stats_failed"] is False

    # Zonas y tenants en SQLite (mapeo zone_tenant_map respetado)
    t_net, t_cli = _stats_rows(session)
    zones = {z.cf_zone_id: z for z in session.exec(select(Zone)).all()}
    assert zones["zone-net"].tenant_id == t_net
    assert zones["zone-cli"].tenant_id == t_cli

    # Eventos insertados en siem.events (un INSERT por zona), normalizados y con tenant/zone
    event_inserts = ch.inserts_of("siem.events")
    assert len(event_inserts) == 2
    cols = event_inserts[0][1]
    assert all(c == EVENTS_COLUMNS for _, c in event_inserts)
    rows = [r for zone_rows, _ in event_inserts for r in zone_rows]
    assert len(rows) == 4
    by_ray = {dict(zip(cols, r))["cf_ray"]: dict(zip(cols, r)) for r in rows}
    assert set(by_ray) == {"n1", "n2", "n3", "c1"}
    assert by_ray["n1"]["tenant_id"] == t_net and by_ray["n1"]["zone_id"] == "zone-net"
    assert by_ray["n1"]["event_type"] == 1
    assert by_ray["n1"]["asn"] == 48090
    assert by_ray["n1"]["path"] == "/wp-login.php"
    assert by_ray["n1"]["datetime"] == NOW - timedelta(hours=2)
    assert by_ray["n1"]["datetime"].tzinfo is not None
    assert by_ray["n3"]["client_ip"] == "2001:db8::1"  # IPv6 no se pierde
    assert by_ray["c1"]["tenant_id"] == t_cli and by_ray["c1"]["zone_id"] == "zone-cli"

    # Checkpoint por zona: aware UTC también en SQLite
    for zid in ("zone-net", "zone-cli"):
        state = session.get(PollState, zid)
        assert state is not None
        assert state.last_ts == NOW
        assert state.last_ts.tzinfo is not None

    # Primera pasada: ventana de lookback de 24h
    assert len(api.firewall_calls) == 2
    for call in api.firewall_calls:
        assert call["since"] == NOW - timedelta(hours=24)
        assert call["until"] == NOW
        assert call["limit"] == 1000

    # daily_stats: 2 zonas x 2 días. En esta pasada el FakeCH no tenía métricas de
    # eventos, así que blocked/unique_ips/threats salen a 0 y requests de Cloudflare.
    stats_rows, stats_cols = ch.single_insert("siem.daily_stats")
    assert stats_cols == DAILY_STATS_COLUMNS
    assert len(stats_rows) == 4
    stats = {(d["day"], d["zone_id"]): d for d in (dict(zip(stats_cols, r)) for r in stats_rows)}
    today_net = stats[(date(2026, 12, 27), "zone-net")]
    assert today_net["requests"] == 18501 and today_net["tenant_id"] == t_net
    assert today_net["blocked"] == 0 and today_net["unique_ips"] == 0 and today_net["threats"] == 0
    assert today_net["updated_at"] == NOW
    yest_net = stats[(date(2026, 12, 26), "zone-net")]
    assert yest_net["requests"] == 100 and yest_net["tenant_id"] == t_net
    today_cli = stats[(date(2026, 12, 27), "zone-cli")]
    assert today_cli["requests"] == 5 and today_cli["tenant_id"] == t_cli
    assert stats[(date(2026, 12, 26), "zone-cli")]["requests"] == 6


def test_daily_stats_usa_metricas_de_eventos_de_clickhouse(session, cfg):
    api = _base_api()
    ch = FakeClickHouse()
    first = run_pass(cfg, api=api, ch=ch, session=session, now=NOW)
    assert first["stats_rows"] == 4
    t_net, t_cli = _stats_rows(session)

    ch2 = FakeClickHouse()
    ch2.event_stats_rows = [
        (date(2026, 12, 27), t_net, "zone-net", 3, 2, 3, 1),
        (date(2026, 12, 27), t_cli, "zone-cli", 1, 1, 1, 0),
    ]
    api2 = _base_api()
    # segunda pasada 15 min después
    now2 = NOW + timedelta(minutes=15)
    summary = run_pass(cfg, api=api2, ch=ch2, session=session, now=now2)
    assert summary["stats_rows"] == 4
    stats_rows, stats_cols = ch2.single_insert("siem.daily_stats")
    stats = {(d["day"], d["zone_id"]): d for d in (dict(zip(stats_cols, r)) for r in stats_rows)}
    today_net = stats[(date(2026, 12, 27), "zone-net")]
    assert today_net["threats"] == 3
    assert today_net["blocked"] == 2
    assert today_net["unique_ips"] == 3
    assert today_net["challenged"] == 1
    assert today_net["requests"] == 18501
    today_cli = stats[(date(2026, 12, 27), "zone-cli")]
    assert (today_cli["threats"], today_cli["blocked"], today_cli["unique_ips"], today_cli["challenged"]) == (1, 1, 1, 0)


def test_segunda_pasada_solapa_y_deduplica_por_cf_ray(session, cfg):
    api = _base_api()
    ch = FakeClickHouse()
    run_pass(cfg, api=api, ch=ch, session=session, now=NOW)

    now2 = NOW + timedelta(minutes=15)
    # Nuevo evento entre las dos pasadas; n3 (NOW-3min) cae dentro del solape de 10 min
    api.firewall["zone-net"].append(make_event(now2 - timedelta(minutes=2), ip="4.4.4.4", ray="n4"))
    ch.inserted.clear()
    api.firewall_calls.clear()

    summary = run_pass(cfg, api=api, ch=ch, session=session, now=now2)

    net_call = next(c for c in api.firewall_calls if c["zone_id"] == "zone-net")
    assert net_call["since"] == NOW - timedelta(minutes=10)  # checkpoint - solape
    assert net_call["until"] == now2
    assert summary["events_fetched"] == 2  # n3 (solape) + n4 (nuevo)
    assert summary["events_skipped"] == 1  # n3 ya existía
    assert summary["events_inserted"] == 1

    rows, cols = ch.single_insert("siem.events")
    assert [dict(zip(cols, r))["cf_ray"] for r in rows] == ["n4"]
    assert session.get(PollState, "zone-net").last_ts == now2


def test_error_en_una_zona_no_para_el_resto(session, cfg):
    api = _base_api()
    ch = FakeClickHouse()

    def boom(since, until, limit):
        raise RuntimeError("GraphQL: rate limited")

    api.firewall["zone-net"] = boom
    zones = [{"id": "zone-net", "name": "alexmilla.net"}, {"id": "zone-cli", "name": "client.example"}]
    api.zones = zones

    summary = run_pass(cfg, api=api, ch=ch, session=session, now=NOW)

    assert summary["zones_failed"] == 1 and summary["zones_ok"] == 1
    assert summary["events_inserted"] == 1
    assert [z["zone_id"] for z in summary["zones"]] == ["zone-cli"]
    assert session.get(PollState, "zone-net") is None
    assert session.get(PollState, "zone-cli") is not None
    rows, cols = ch.single_insert("siem.events")
    assert [dict(zip(cols, r))["cf_ray"] for r in rows] == ["c1"]
    stats_rows, stats_cols = ch.single_insert("siem.daily_stats")
    assert {dict(zip(stats_cols, r))["zone_id"] for r in stats_rows} == {"zone-cli"}


def test_fallo_de_insert_en_clickhouse_no_avanza_checkpoint(session, cfg):
    api = _base_api()
    ch = FakeClickHouse()
    original_insert = ch.insert

    def failing_insert(table, data, column_names=None, **kw):
        if table == "siem.events" and data and data[0][1] == "zone-net":
            raise RuntimeError("ClickHouse insert failed")
        return original_insert(table, data, column_names=column_names, **kw)

    ch.insert = failing_insert
    summary = run_pass(cfg, api=api, ch=ch, session=session, now=NOW)

    assert summary["zones_failed"] == 1 and summary["zones_ok"] == 1
    assert session.get(PollState, "zone-net") is None
    assert session.get(PollState, "zone-cli") is not None


def test_daily_stats_omite_filas_cuya_consulta_http_falla(session, cfg):
    api = _base_api()
    api.zones = [{"id": "zone-net", "name": "alexmilla.net"}]
    api.http_requests[("zone-net", date(2026, 12, 27))] = RuntimeError("GraphQL: HTTP 500")
    ch = FakeClickHouse()

    summary = run_pass(cfg, api=api, ch=ch, session=session, now=NOW)

    assert summary["stats_rows"] == 1 and summary["stats_failed"] is False
    rows, cols = ch.single_insert("siem.daily_stats")
    parsed = [dict(zip(cols, r)) for r in rows]
    assert [p["day"] for p in parsed] == [date(2026, 12, 26)]
    assert parsed[0]["requests"] == 100


def test_fallo_global_de_daily_stats_no_pierde_eventos(session, cfg):
    api = _base_api()
    ch = FakeClickHouse()
    ch.fail_event_stats = True

    summary = run_pass(cfg, api=api, ch=ch, session=session, now=NOW)

    assert summary["events_inserted"] == 4
    assert summary["stats_failed"] is True and summary["stats_rows"] == 0
    assert ch.inserts_of("siem.daily_stats") == []
    assert summary["zones_ok"] == 2
