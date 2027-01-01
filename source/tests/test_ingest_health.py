"""Tests de paginación segura, checkpoint honesto, salud poll_run y ciclos de vida."""
from __future__ import annotations

import json
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import inspect
from sqlmodel import Session, select

from app import migrations
from app.db import get_engine, init_db
from app.ingest_health import recent_alerts, zone_health
from app.models import PollRun, PollState, Tenant, Zone
from ingest import cf_poller
from ingest.cf_poller import CloudflareApi, FetchResult, run_pass
from ingest.schema import EVENTS_COLUMNS
from tests.conftest import FakeClickHouse, make_event, parse_dt, utc

NOW = utc(2027, 1, 1, 12, 0, 0)
ZONES = [{"id": "zone-net", "name": "alexmilla.net"}]


def _api(events: list[dict]):
    from tests.conftest import FakeCloudflareApi

    api = FakeCloudflareApi(ZONES)
    api.firewall["zone-net"] = events
    api.http_requests = {("zone-net", (NOW - timedelta(days=i)).date()): 10 for i in range(2)}
    return api


def _cfg(cfg: dict) -> dict:
    return {
        **cfg,
        "cloudflare": {**cfg["cloudflare"], "dataset_retention_hours": 24},
    }


def test_migracion_8_crea_poll_run_sin_perder_datos(session):
    eng = session.get_bind()
    with eng.begin() as conn:
        conn.exec_driver_sql("DROP TABLE poll_run")
        conn.exec_driver_sql("PRAGMA user_version = 7")
    before = session.exec(select(PollState)).all()
    applied = migrations.apply_migrations(eng)
    assert applied == [8] and migrations.schema_version(eng) == 8
    assert "poll_run" in inspect(eng).get_table_names()
    with Session(eng) as s:
        assert s.exec(select(PollState)).all() == before
    assert migrations.apply_migrations(eng) == []


def test_run_pass_registra_poll_run_ok_y_dedupe(session, cfg):
    api = _api([make_event(NOW - timedelta(minutes=3), ray="r1")])
    ch = FakeClickHouse()
    summary = run_pass(_cfg(cfg), api=api, ch=ch, session=session, now=NOW)
    assert summary["zones_ok"] == 1 and summary["zones_failed"] == 0
    run = session.exec(select(PollRun).order_by(PollRun.id.desc())).first()
    assert run.zone_id == "zone-net" and run.kind == "poll"
    assert run.events_downloaded == 1 and run.events_inserted == 1 and run.events_skipped == 0
    assert run.truncated is False and run.gap_detected is False and run.error is None
    assert run.max_sample_interval == 1 and run.lag_minutes == 0
    assert session.get(PollState, "zone-net").last_ts == NOW

    # segunda pasada con solape: duplicado omitido por cf_ray
    api2 = _api([make_event(NOW - timedelta(minutes=3), ray="r1")])
    now2 = NOW + timedelta(minutes=15)
    summary2 = run_pass(_cfg(cfg), api=api2, ch=ch, session=session, now=now2)
    assert summary2["events_inserted"] == 0 and summary2["events_skipped"] == 1
    latest = session.exec(select(PollRun).order_by(PollRun.id.desc())).first()
    assert latest.events_skipped == 1 and latest.events_inserted == 0


def test_dedupe_sin_rayname_por_event_hash(session, cfg):
    ev = make_event(NOW - timedelta(minutes=3), ray="")
    api = _api([ev])
    ch = FakeClickHouse()
    run_pass(_cfg(cfg), api=api, ch=ch, session=session, now=NOW)
    rows, cols = ch.single_insert("siem.events")
    row = dict(zip(cols, rows[0]))
    assert row["cf_ray"] == "" and len(row["event_hash"]) == 40
    # misma pasada solapada: se omite por event_hash sin duplicar
    api2 = _api([make_event(NOW - timedelta(minutes=3), ray="")])
    ch2 = FakeClickHouse()
    ch2.existing_hashes = set(ch.existing_hashes)
    summary2 = run_pass(_cfg(cfg), api=api2, ch=ch2, session=session, now=NOW + timedelta(minutes=15))
    assert summary2["events_inserted"] == 0 and summary2["events_skipped"] == 1


def test_truncamiento_no_avanza_checkpoint_y_queda_en_poll_run(session, cfg):
    class Boom(Exception):
        pass

    def truncated(since, until, limit):
        return FetchResult(rows=[make_event(since, ray="t1")], truncated=True,
                           warnings=["presupuesto agotado; truncamiento explícito"])

    api = _api([])
    api.firewall["zone-net"] = truncated
    ch = FakeClickHouse()
    summary = run_pass(_cfg(cfg), api=api, ch=ch, session=session, now=NOW)
    assert summary["zones_truncated"] == 1 and summary["zones_ok"] == 0
    assert session.get(PollState, "zone-net") is None
    run = session.exec(select(PollRun).order_by(PollRun.id.desc())).first()
    assert run.truncated is True and run.error and "trunc" in run.error.lower()
    alerts = recent_alerts(session, ["zone-net"], NOW, hours=24)
    assert len(alerts) == 1 and alerts[0].truncated is True
    health = zone_health(session, NOW)
    assert health[0]["stale"] is True and health[0]["domain"] == "alexmilla.net"


def test_hueco_registrado_y_checkpoint_avanza(session, cfg):
    session.add(PollState(zone_id="zone-net", last_ts=NOW - timedelta(days=3)))
    session.commit()
    api = _api([])
    ch = FakeClickHouse()
    summary = run_pass(_cfg(cfg), api=api, ch=ch, session=session, now=NOW)
    assert summary["gaps"] and summary["gaps"][0]["domain"] == "alexmilla.net"
    run = session.exec(select(PollRun).order_by(PollRun.id.desc())).first()
    assert run.gap_detected is True and run.gap_from is not None and run.gap_to is not None
    assert run.window_from == NOW - timedelta(hours=24)
    assert session.get(PollState, "zone-net").last_ts == NOW


def test_zona_desaparecida_inactiva_y_cambio_tenant_auditado(session, cfg):
    t_old = Tenant(name="antiguo")
    session.add(t_old)
    session.commit()
    session.add(Zone(cf_zone_id="zone-old", domain="viejo.test", tenant_id=t_old.id, active=True))
    session.add(Zone(cf_zone_id="zone-net", domain="alexmilla.net", tenant_id=t_old.id, active=True))
    session.commit()
    api = _api([make_event(NOW - timedelta(hours=1), ray="c1")])
    ch = FakeClickHouse()
    run_pass(_cfg(cfg), api=api, ch=ch, session=session, now=NOW)
    old = session.get(Zone, "zone-old")
    assert old is not None and old.active is False
    net = session.get(Zone, "zone-net")
    t_new = session.exec(select(Tenant).where(Tenant.name == "alex-proyectos")).one()
    assert net.tenant_id == t_new.id
    runs = session.exec(select(PollRun)).all()
    lifecycle = [r for r in runs if r.kind == "lifecycle"]
    assert lifecycle and lifecycle[0].zone_id == "zone-old"
    tenant_run = [r for r in runs if r.zone_id == "zone-net"][0]
    assert "tenant_change" in json.loads(tenant_run.details_json)


def test_backfill_solo_inserta_ausentes_y_no_mueve_checkpoint(session, cfg):
    checkpoint = NOW - timedelta(hours=2)
    session.add(PollState(zone_id="zone-net", last_ts=checkpoint))
    session.commit()
    old_ev = make_event(NOW - timedelta(hours=5), ray="b1")
    api = _api([old_ev])
    ch = FakeClickHouse()
    summary = run_pass(_cfg(cfg), api=api, ch=ch, session=session, now=NOW, backfill_hours=6)
    assert summary["events_inserted"] == 1
    assert session.get(PollState, "zone-net").last_ts == checkpoint
    run = session.exec(select(PollRun).order_by(PollRun.id.desc())).first()
    assert run.kind == "backfill"

    api2 = _api([old_ev])
    summary2 = run_pass(_cfg(cfg), api=api2, ch=ch, session=session, now=NOW + timedelta(minutes=10),
                        backfill_hours=6)
    assert summary2["events_inserted"] == 0 and summary2["events_skipped"] == 1
    assert session.get(PollState, "zone-net").last_ts == checkpoint


def test_backfill_sin_checkpoint_fija_checkpoint_actual(session, cfg):
    ev = make_event(NOW - timedelta(hours=5), ray="bf1")
    api = _api([ev])
    ch = FakeClickHouse()
    assert session.get(PollState, "zone-net") is None
    summary = run_pass(_cfg(cfg), api=api, ch=ch, session=session, now=NOW, backfill_hours=6)
    assert summary["events_inserted"] == 1
    assert session.get(PollState, "zone-net").last_ts == NOW
    run = session.exec(select(PollRun).order_by(PollRun.id.desc())).first()
    assert run.kind == "backfill" and run.truncated is False and run.error is None


def test_backfill_truncado_no_avanza_checkpoint(session, cfg):
    old_checkpoint = NOW - timedelta(hours=2)
    session.add(PollState(zone_id="zone-net", last_ts=old_checkpoint))
    session.commit()

    def truncated(since, until, limit):
        return FetchResult(rows=[make_event(since + timedelta(minutes=1), ray="bt1")], truncated=True,
                           warnings=["presupuesto agotado"])

    api = _api([])
    api.firewall["zone-net"] = truncated
    ch = FakeClickHouse()
    summary = run_pass(_cfg(cfg), api=api, ch=ch, session=session, now=NOW, backfill_hours=6)
    assert summary["zones_truncated"] == 1
    assert session.get(PollState, "zone-net").last_ts == old_checkpoint
    run = session.exec(select(PollRun).order_by(PollRun.id.desc())).first()
    assert run.kind == "backfill" and run.truncated is True and run.error


def test_backfill_fuera_de_retencion_registra_hueco_y_no_mueve_checkpoint(session, cfg):
    old_checkpoint = NOW - timedelta(days=5)
    session.add(PollState(zone_id="zone-net", last_ts=old_checkpoint))
    session.commit()
    # cfg retention=24h; se piden 48h -> hueco de ahora-48h hasta ahora-24h
    api = _api([make_event(NOW - timedelta(hours=2), ray="bg1")])
    ch = FakeClickHouse()
    summary = run_pass(_cfg(cfg), api=api, ch=ch, session=session, now=NOW, backfill_hours=48)
    assert summary["gaps"] and summary["gaps"][0]["domain"] == "alexmilla.net"
    run = session.exec(select(PollRun).order_by(PollRun.id.desc())).first()
    assert run.kind == "backfill" and run.gap_detected is True
    assert run.window_from == NOW - timedelta(hours=24)
    assert run.gap_from == NOW - timedelta(hours=48)
    assert run.gap_to == NOW - timedelta(hours=24)
    assert summary["events_inserted"] == 1
    assert session.get(PollState, "zone-net").last_ts == old_checkpoint


def test_poller_usa_capacidades_confirmadas_y_fallback_datetimehour(session, cfg):
    from ingest.fields import build_availability

    now = NOW
    matrix = build_availability([{
        "zone_id": "zone-net", "domain": "alexmilla.net",
        "fields": {},
        "capabilities": {
            "firewall_cursor_rayName_gt": "denied",
            "http_time": {"datetime": "denied", "datetimeHour": "ok"},
        },
        "http_requests_adaptive_groups": {
            "host": "ok", "method": "ok", "status": "denied", "country": "ok", "path": "denied",
        },
    }])
    api = _api([make_event(now - timedelta(minutes=3), ray="cp1")])
    api.http_requests = {("zone-net", now.date()): 10, ("zone-net", (now - timedelta(days=1)).date()): 10}
    time_fields: list[str] = []

    def hourly(since, until, dims, time_field=None):
        time_fields.append(str(time_field))
        return [{"datetimeHour": "2027-01-01T10:00:00Z", "count": 3,
                 "clientRequestHTTPHost": "www.example.test", "clientRequestHTTPMethodName": "GET",
                 "clientCountryName": "ES"}]

    api.http_hourly["zone-net"] = hourly
    ch = FakeClickHouse()
    summary = run_pass(_cfg(cfg), api=api, ch=ch, session=session, now=now, matrix=matrix)
    assert summary["http_agg_failed"] is False and summary["http_agg_rows"] >= 1
    assert api.firewall_calls[-1]["allow_cursor"] is False
    assert time_fields and set(time_fields) == {"datetimeHour"}


def test_salud_usal_por_defecto_y_recent_alerts_scoped(session):
    session.add(Tenant(name="t1"))
    session.commit()
    session.add(Zone(cf_zone_id="z1", domain="uno.test", tenant_id=1, active=True))
    session.add(PollRun(zone_id="z1", domain="uno.test", started_at=NOW - timedelta(hours=5),
                        finished_at=NOW - timedelta(hours=5), gap_detected=True))
    session.add(PollRun(zone_id="z2", domain="dos.test", started_at=NOW - timedelta(hours=1),
                        finished_at=NOW - timedelta(hours=1), truncated=True))
    session.commit()
    assert [r.zone_id for r in recent_alerts(session, ["z1"], NOW)] == ["z1"]
    assert len(recent_alerts(session, None, NOW)) == 2
    health = zone_health(session, NOW, zone_ids=["z1"])
    assert len(health) == 1 and health[0]["stale"] is True


# --------------------------------------------------------------------------- paginación extrema


def _cursor_api(
    events: list[dict], calls: list[dict], *, support_cursor: bool = True,
    cursor_error: str | None = None, network_error: bool = False,
) -> CloudflareApi:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        q = body["query"]
        vars_ = body["variables"]
        calls.append({"query": q, "vars": vars_})
        if "rayName_gt" in q and network_error:
            raise httpx.ConnectError("sin red")
        if "rayName_gt" in q and cursor_error:
            return httpx.Response(200, json={"errors": [{"message": cursor_error}]})
        since = parse_dt(vars_["since"])
        until = parse_dt(vars_["until"])
        limit = int(vars_["limit"])
        rows = [e for e in events if since <= parse_dt(e["datetime"]) < until]
        rows.sort(key=lambda e: (e["datetime"], e.get("rayName", "")))
        if "rayName_gt" in q:
            if not support_cursor:
                return httpx.Response(200, json={"errors": [{"message": "unknown argument rayName_gt"}]})
            ray = vars_.get("ray") or ""
            rows = [e for e in rows if e.get("rayName", "") > ray]
        page = rows[:limit]
        return httpx.Response(200, json={
            "data": {"viewer": {"zones": [{"firewallEventsAdaptive": page}]}}, "errors": None,
        })

    api = CloudflareApi("token", attempts=1)
    api._client = httpx.Client(transport=httpx.MockTransport(handler))
    return api


def test_paginacion_extrema_mismo_segundo_cero_perdidas_y_duplicados():
    base = utc(2027, 1, 1, 10, 0, 0)
    events = [make_event(base, ray=f"ray{i:02d}") for i in range(7)]
    calls: list[dict] = []
    api = _cursor_api(events, calls, support_cursor=True)
    result = api.fetch_firewall_detailed(
        "z1", base, base + timedelta(minutes=2), limit=3, allow_cursor=True,
    )
    assert result.truncated is False
    assert sorted(r["rayName"] for r in result.rows) == [f"ray{i:02d}" for i in range(7)]
    assert any("rayName_gt" in c["query"] for c in calls)
    # sin duplicados
    assert len({r["rayName"] for r in result.rows}) == 7


def test_paginacion_sin_cursor_compuesto_trunca_explicitamente():
    base = utc(2027, 1, 1, 10, 0, 0)
    events = [make_event(base, ray=f"ray{i:02d}") for i in range(7)]
    calls: list[dict] = []
    api = _cursor_api(events, calls, support_cursor=False)
    result = api.fetch_firewall_detailed(
        "z1", base, base + timedelta(minutes=2), limit=3, allow_cursor=True,
    )
    assert result.truncated is True
    assert any("cursor compuesto" in w.lower() for w in result.warnings)
    assert len(result.rows) == 3


def test_cursor_rechazado_generico_es_truncamiento_controlado_no_excepcion():
    base = utc(2027, 1, 1, 10, 0, 0)
    events = [make_event(base, ray=f"ray{i:02d}") for i in range(7)]
    api = _cursor_api(events, [], support_cursor=True, cursor_error="backend custom rejection xyz")
    result = api.fetch_firewall_detailed(
        "z1", base, base + timedelta(minutes=2), limit=3, allow_cursor=True,
    )
    assert result.truncated is True and any("no soportado" in w.lower() for w in result.warnings)
    assert len(result.rows) == 3


def test_cursor_error_autenticacion_y_red_no_se_tragan():
    base = utc(2027, 1, 1, 10, 0, 0)
    events = [make_event(base, ray=f"ray{i:02d}") for i in range(7)]
    api_auth = _cursor_api(events, [], cursor_error="Unauthorized: invalid API key")
    with pytest.raises(cf_poller.CloudflareApiError):
        api_auth.fetch_firewall_detailed(
            "z1", base, base + timedelta(minutes=2), limit=3, allow_cursor=True,
        )
    api_net = _cursor_api(events, [], network_error=True)
    with pytest.raises(httpx.ConnectError):
        api_net.fetch_firewall_detailed(
            "z1", base, base + timedelta(minutes=2), limit=3, allow_cursor=True,
        )


def test_cursor_no_confirmado_no_se_intenta():
    base = utc(2027, 1, 1, 10, 0, 0)
    events = [make_event(base, ray=f"ray{i:02d}") for i in range(7)]
    calls: list[dict] = []
    api = _cursor_api(events, calls, support_cursor=True)
    result = api.fetch_firewall_detailed("z1", base, base + timedelta(minutes=2), limit=3)
    assert result.truncated is True
    assert any("no confirmado" in w.lower() for w in result.warnings)
    assert not any("rayName_gt" in c["query"] for c in calls)


def test_paginacion_presupuesto_agotado_trunca_explicitamente():
    base = utc(2027, 1, 1, 10, 0, 0)
    events = [make_event(base, ray=f"ray{i:02d}") for i in range(7)]
    calls: list[dict] = []
    api = _cursor_api(events, calls, support_cursor=True)
    result = api.fetch_firewall_detailed(
        "z1", base, base + timedelta(minutes=2), limit=3, allow_cursor=True, max_subwindows=1,
    )
    assert result.truncated is True
    assert any("presupuesto" in w.lower() for w in result.warnings)


def test_normalize_pais_nombre_y_desconocido_sin_truncar():
    from ingest.cf_poller import normalize

    warnings: list[str] = []
    ev = make_event(NOW, ray="c1", clientCountryName="Netherlands")
    row = dict(zip(EVENTS_COLUMNS, normalize(ev, 1, "z", warnings)))
    assert row["country"] == "NL" and warnings == []
    ev2 = make_event(NOW, ray="c2", clientCountryName="Atlantis")
    row2 = dict(zip(EVENTS_COLUMNS, normalize(ev2, 1, "z", warnings)))
    assert row2["country"] == "XX" and any("Atlantis" in w for w in warnings)
