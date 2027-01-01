"""Tests de http_agg_hourly: paginación/truncamiento visible, agregación, salud e idempotencia."""
from __future__ import annotations

import json
from datetime import date, timedelta

import httpx
from sqlmodel import Session, select

from app.ingest_health import recent_alerts, zone_health
from app.models import PollRun, PollState, Tenant, Zone
from ingest.cf_poller import (
    HTTP_AGG_COLUMNS,
    CloudflareApi,
    HttpGroupsResult,
    refresh_http_agg,
    run_pass,
)
from ingest.fields import build_availability
from tests.conftest import FakeClickHouse, FakeCloudflareApi, make_event, parse_dt, utc

NOW = utc(2027, 1, 1, 12, 0, 0)
ZONE = "zone-net"
DOMAIN = "alexmilla.net"


def _matrix(*, dims: dict[str, str] | None = None, time_caps: dict[str, str] | None = None,
            cursor: str | None = None, with_caps: bool = True) -> dict:
    entry: dict = {
        "zone_id": ZONE,
        "domain": DOMAIN,
        "http_requests_adaptive_groups": dims or {"host": "ok", "method": "ok", "status": "denied",
                                                  "country": "ok", "path": "denied"},
    }
    if with_caps:
        entry["capabilities"] = {
            "firewall_cursor_rayName_gt": cursor or "denied",
            "http_time": time_caps or {"datetime": "denied", "datetimeHour": "ok"},
        }
    return build_availability([entry], generated_at=NOW)


def _cfg(cfg: dict, days: int = 1) -> dict:
    return {**cfg, "cloudflare": {**cfg["cloudflare"], "daily_stats_refresh_days": days}}


def test_refresh_http_agg_agrega_dimensiones_parciales_e_idempotente(session, cfg):
    rows = [
        {"datetimeHour": "2027-01-01T10:00:00Z", "count": 5, "clientRequestHTTPHost": "WWW.Example.Test",
         "clientRequestHTTPMethodName": "get", "clientCountryName": "NL"},
        {"datetimeHour": "2027-01-01T10:00:00Z", "count": 3, "clientRequestHTTPHost": "www.example.test",
         "clientRequestHTTPMethodName": "GET", "clientCountryName": "Netherlands"},
        {"datetimeHour": "2027-01-01T11:00:00Z", "count": 2, "clientRequestHTTPHost": "api.example.test",
         "clientRequestHTTPMethodName": "post", "clientCountryName": "ES"},
    ]
    calls: list[dict] = []

    def hourly(since, until, dims, time_field=None):
        calls.append({"since": since, "until": until, "dims": dims, "time_field": time_field})
        return rows if since.date() == NOW.date() else []

    api = FakeCloudflareApi([{"id": ZONE, "name": DOMAIN}])
    api.http_hourly[ZONE] = hourly
    matrix = _matrix()
    ch = FakeClickHouse()
    zones = [{"zone_id": ZONE, "domain": DOMAIN, "tenant_id": 1}]
    now = utc(2027, 1, 1, 12, 0, 0)

    res1 = refresh_http_agg(_cfg(cfg), api=api, ch=ch, zones=zones, now=now, matrix=matrix,
                            session=session, time_field_by_zone={ZONE: "datetimeHour"})
    assert res1 == {"rows": 2, "failed": False}
    assert calls and all(c["time_field"] == "datetimeHour" for c in calls)
    assert calls[0]["dims"]["status"] is False and calls[0]["dims"]["host"] is True  # dimensión parcial
    ins = ch.inserts_of("siem.http_agg_hourly")
    assert len(ins) == 1
    data, cols = ins[0]
    assert cols == HTTP_AGG_COLUMNS
    d = [dict(zip(cols, r)) for r in data]
    by = {(r["host"], r["hour"].hour): r for r in d}
    assert by[("www.example.test", 10)]["requests"] == 8  # suma 5+3, host minúsculas
    assert by[("www.example.test", 10)]["method"] == "GET" and by[("www.example.test", 10)]["status"] == 0
    assert by[("www.example.test", 10)]["country"] == "NL"
    assert by[("api.example.test", 11)]["requests"] == 2
    assert all(r["tenant_id"] == 1 and r["zone_id"] == ZONE for r in d)

    # Idempotencia: misma clave y mismo total en la segunda pasada (ReplacingMergeTree)
    now2 = now + timedelta(minutes=15)
    res2 = refresh_http_agg(_cfg(cfg), api=api, ch=ch, zones=zones, now=now2, matrix=matrix,
                            session=session, time_field_by_zone={ZONE: "datetimeHour"})
    assert res2 == {"rows": 2, "failed": False}
    ins2 = ch.inserts_of("siem.http_agg_hourly")
    assert len(ins2) == 2
    d2 = [dict(zip(ins2[1][1], r)) for r in ins2[1][0]]
    key = lambda r: (r["hour"], r["zone_id"], r["tenant_id"], r["host"], r["method"], r["status"], r["country"])
    assert {key(r): r["requests"] for r in d} == {key(r): r["requests"] for r in d2}
    runs = session.exec(select(PollRun).where(PollRun.kind == "http_agg")).all()
    assert len(runs) == 2 and all(r.error is None and not r.truncated for r in runs)


def test_fetch_http_hourly_pagina_por_mitades_y_marca_truncamiento():
    base = utc(2027, 1, 1, 10, 0, 0)
    groups = [
        {"dt": base + timedelta(seconds=30 * i), "count": i + 1,
         "clientRequestHTTPHost": f"h{i}.example.test", "clientRequestHTTPMethodName": "GET",
         "clientCountryName": "NL"}
        for i in range(7)
    ]
    calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        q = body["query"]
        v = body["variables"]
        calls.append({"q": q, "v": v})
        time_field = "datetimeHour" if "datetimeHour" in q else "datetime"
        since, until = parse_dt(v["since"]), parse_dt(v["until"])
        matching = [g for g in groups if since <= g["dt"] < until]
        matching.sort(key=lambda g: g["dt"])
        page = []
        for g in matching[: int(v["limit"])]:
            row = {"count": g["count"], time_field: g["dt"].strftime("%Y-%m-%dT%H:%M:%SZ"),
                   "clientRequestHTTPHost": g["clientRequestHTTPHost"],
                   "clientRequestHTTPMethodName": g["clientRequestHTTPMethodName"],
                   "clientCountryName": g["clientCountryName"]}
            page.append(row)
        return httpx.Response(200, json={
            "data": {"viewer": {"zones": [{"httpRequestsAdaptiveGroups": page}]}}, "errors": None,
        })

    api = CloudflareApi("token", attempts=1)
    api._client = httpx.Client(transport=httpx.MockTransport(handler))
    dims = {"host": True, "method": True, "status": False, "country": True, "path": False}
    result = api.fetch_http_hourly(
        "z1", base, base + timedelta(minutes=5), dims=dims, limit=2, time_field="datetime",
    )
    assert isinstance(result, HttpGroupsResult)
    assert result.truncated is False
    assert sorted(r["count"] for r in result.rows) == list(range(1, 8))
    assert len(calls) > 1 and all("datetimeHour" not in c["q"] for c in calls)

    # Fallback a datetimeHour: la query usa esa dimensión y la respuesta se conserva.
    res_hour = api.fetch_http_hourly(
        "z1", base, base + timedelta(minutes=5), dims=dims, limit=50, time_field="datetimeHour",
    )
    assert res_hour.truncated is False and len(res_hour.rows) == 7
    assert "datetimeHour" in calls[-1]["q"] and all("datetimeHour" in r for r in res_hour.rows)

    # Mismo segundo lleno con limit pequeño: no se puede dividir más -> truncamiento visible.
    same = base.replace(minute=0, second=0)
    groups[:] = [{"dt": same, "count": 1, "clientRequestHTTPHost": f"h{i}.test",
                  "clientRequestHTTPMethodName": "GET", "clientCountryName": "NL"} for i in range(7)]
    res_full = api.fetch_http_hourly(
        "z1", same, same + timedelta(minutes=1), dims=dims, limit=3, time_field="datetime",
    )
    assert res_full.truncated is True and res_full.warnings
    assert len(res_full.rows) == 3


def test_refresh_http_agg_error_parcial_por_dia_falla_y_queda_en_salud(session, cfg):
    now = utc(2027, 1, 2, 12, 0, 0)
    t = Tenant(name="t")
    session.add(t)
    session.flush()
    session.add(Zone(cf_zone_id=ZONE, domain=DOMAIN, tenant_id=t.id, active=True))
    session.commit()
    seen: list[date] = []

    def hourly(since, until, dims, time_field=None):
        seen.append(since.date())
        if since.date() == date(2027, 1, 1):
            raise RuntimeError("GraphQL: error simulado del día")
        return [{"datetime": "2027-01-02T10:00:00Z", "count": 4,
                 "clientRequestHTTPHost": "www.example.test", "clientRequestHTTPMethodName": "GET",
                 "clientCountryName": "ES"}]

    api = FakeCloudflareApi([{"id": ZONE, "name": DOMAIN}])
    api.http_hourly[ZONE] = hourly
    ch = FakeClickHouse()
    zones = [{"zone_id": ZONE, "domain": DOMAIN, "tenant_id": 1}]
    res = refresh_http_agg(
        _cfg(cfg, days=2), api=api, ch=ch, zones=zones, now=now, matrix=_matrix(),
        session=session, time_field_by_zone={ZONE: "datetimeHour"},
    )
    assert res["failed"] is True and res["rows"] == 1
    assert set(seen) == {date(2027, 1, 2), date(2027, 1, 1)}
    # El día bueno se inserta igualmente
    data, cols = ch.single_insert("siem.http_agg_hourly")
    assert dict(zip(cols, data[0]))["requests"] == 4
    run = session.exec(select(PollRun).where(PollRun.kind == "http_agg")).one()
    assert run.error and "2027-01-01" in run.error and "error simulado" in run.error
    assert run.truncated is False
    alerts = recent_alerts(session, [ZONE], now, hours=24)
    assert [a.id for a in alerts] == [run.id]
    health = zone_health(session, now, zone_ids=[ZONE])
    assert health[0]["last_http"] is not None and health[0]["last_http"].error == run.error


def test_run_pass_http_agg_failed_true_si_falla_un_dia(session, cfg):
    now = utc(2027, 1, 1, 12, 0, 0)
    api = FakeCloudflareApi([{"id": ZONE, "name": DOMAIN}])
    api.firewall[ZONE] = [make_event(now - timedelta(minutes=3), ray="agg1")]
    api.http_requests = {
        (ZONE, now.date()): 10,
        (ZONE, (now - timedelta(days=1)).date()): 20,
    }

    def hourly(since, until, dims, time_field=None):
        if since.date() == (now - timedelta(days=1)).date():
            raise RuntimeError("GraphQL: fallo de ayer")
        return [{"datetime": "2027-01-01T10:00:00Z", "count": 7,
                 "clientRequestHTTPHost": "www.example.test", "clientRequestHTTPMethodName": "GET",
                 "clientCountryName": "ES"}]

    api.http_hourly[ZONE] = hourly
    ch = FakeClickHouse()
    summary = run_pass(
        _cfg(cfg, days=2), api=api, ch=ch, session=session, now=now, matrix=_matrix(),
    )
    assert summary["http_agg_failed"] is True and summary["http_agg_rows"] == 1
    assert summary["zones_ok"] == 1
    http_runs = session.exec(select(PollRun).where(PollRun.kind == "http_agg")).all()
    assert len(http_runs) == 1 and http_runs[0].error


def test_refresh_http_agg_sin_dimension_temporal_confirmada_es_fallo_visible(session, cfg):
    api = FakeCloudflareApi([{"id": ZONE, "name": DOMAIN}])
    api.http_hourly[ZONE] = []
    ch = FakeClickHouse()
    zones = [{"zone_id": ZONE, "domain": DOMAIN, "tenant_id": 1}]
    matrix = _matrix(with_caps=False)
    res = refresh_http_agg(
        _cfg(cfg), api=api, ch=ch, zones=zones, now=NOW, matrix=matrix,
        session=session, time_field_by_zone={ZONE: ""},
    )
    assert res == {"rows": 0, "failed": True}
    assert ch.inserts_of("siem.http_agg_hourly") == []
    run = session.exec(select(PollRun).where(PollRun.kind == "http_agg")).one()
    assert "dimensión temporal" in (run.error or "").lower()
    assert recent_alerts(session, [ZONE], NOW, hours=24)
