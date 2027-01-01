"""Fixtures y dobles de prueba (Cloudflare API falsa y ClickHouse en memoria)."""
from __future__ import annotations

import os
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from sqlmodel import Session

from app.db import get_engine, init_db

# Entorno de tests: secreto de sesión fijo y sin .env real del proyecto.
os.environ.setdefault("APP_SECRET_KEY", "test-secret-key-for-tests")
os.environ.setdefault("SIEM_ENV_FILE", str(Path(__file__).resolve().parent / "no-such.env"))


def utc(*args: int) -> datetime:
    return datetime(*args, tzinfo=timezone.utc)


def parse_dt(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def make_event(
    dt: datetime,
    ip: str = "93.123.109.165",
    ray: str = "a6f39b06e9830d4a",
    action: str = "block",
    path: str = "/wp-login.php",
    **extra: Any,
) -> dict[str, Any]:
    """Evento con la forma que devuelve firewallEventsAdaptive."""
    ev: dict[str, Any] = {
        "datetime": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "action": action,
        "source": "firewallManaged",
        "ruleId": "9ce4e284ff2a486aaa37d642bff5a079",
        "clientIp": ip,
        "clientAsn": "48090",
        "clientASNDescription": "TECHOFF SRV LIMITED",
        "clientCountryName": "NL",
        "clientRequestPath": path,
        "userAgent": "Mozilla/5.0 (compatible; test-bot)",
        "rayName": ray,
    }
    ev.update(extra)
    return ev


class FakeResult:
    def __init__(self, rows: list[tuple]) -> None:
        self.result_rows = rows


class FakeClickHouse:
    """Sustituto en memoria de clickhouse-connect para los tests."""

    def __init__(self) -> None:
        self.inserted: list[tuple[str, list[tuple], list[str]]] = []
        self.queries: list[tuple[str, dict[str, Any]]] = []
        self.commands: list[str] = []
        self.existing_rays: set[tuple[str, str]] = set()
        self.existing_hashes: set[tuple[str, str]] = set()
        self.inserted_hashes: dict[tuple[str, str], str] = {}
        self.event_stats_rows: list[tuple] = []
        self.ddl = (
            "CREATE TABLE siem.events (...) ENGINE = MergeTree ORDER BY (...)"
            " TTL toDateTime(datetime) + toIntervalDay(90)"
        )
        self.daily_ddl = ""
        self.fail_on_schema = False
        self.fail_event_stats = False
        self.http_agg_created = False
        # Columnas simuladas para system.columns (por defecto el esquema v1 mínimo).
        self.columns: dict[str, set[str]] = {
            "events": {
                "tenant_id", "zone_id", "datetime", "event_type", "client_ip", "asn",
                "asn_name", "country", "method", "path", "user_agent", "status",
                "action", "rule_id", "cf_ray", "ingest_ts",
            },
            "daily_stats": {
                "day", "tenant_id", "zone_id", "requests", "blocked", "unique_ips",
                "threats", "updated_at",
            },
        }

    def insert(self, table: str, data: Any, column_names: list[str] | None = None, **_: Any) -> None:
        cols = list(column_names or [])
        rows = [tuple(r) for r in data]
        self.inserted.append((table, rows, cols))
        if table == "siem.events" and cols:
            idx = {name: i for i, name in enumerate(cols)}
            for row in rows:
                z = str(row[idx["zone_id"]])
                if "cf_ray" in idx and row[idx["cf_ray"]]:
                    ray = str(row[idx["cf_ray"]])
                    self.existing_rays.add((z, ray))
                    if "event_hash" in idx and row[idx["event_hash"]]:
                        self.inserted_hashes[(z, ray)] = str(row[idx["event_hash"]])
                if "event_hash" in idx and row[idx["event_hash"]]:
                    self.existing_hashes.add((z, str(row[idx["event_hash"]])))

    def query(self, sql: str, parameters: dict[str, Any] | None = None, **_: Any) -> FakeResult:
        flat = " ".join(sql.split())
        params = dict(parameters or {})
        self.queries.append((flat, params))
        if flat.startswith("SELECT 1 FROM"):
            if self.fail_on_schema:
                raise RuntimeError("Table siem.events doesn't exist")
            return FakeResult([])
        if flat.startswith("SHOW CREATE TABLE"):
            if "daily_stats" in flat:
                return FakeResult([(self.daily_ddl or self.ddl,)])
            return FakeResult([(self.ddl,)])
        if "FROM system.columns" in flat:
            table = str(params.get("table") or "")
            if table == "daily_stats":
                self.columns["daily_stats"] = {
                    c for c in self.columns.get("daily_stats", set())
                }
            return FakeResult([(name,) for name in sorted(self.columns.get(table, set()))])
        if "SELECT cf_ray, event_hash FROM siem.events" in flat:
            zone_id = str(params.get("zone_id"))
            out: list[tuple] = []
            for (z, ray) in sorted(self.existing_rays):
                if z == zone_id:
                    out.append((ray, self.inserted_hashes.get((z, ray), "")))
            for (z, evh) in sorted(self.existing_hashes):
                if z == zone_id and not any(r[1] == evh for r in out):
                    out.append(("", evh))
            return FakeResult(out)
        if "SELECT cf_ray FROM siem.events" in flat:
            zone_id = str(params.get("zone_id"))
            return FakeResult([(ray,) for (z, ray) in sorted(self.existing_rays) if z == zone_id])
        if "toDate(datetime) AS day" in flat:
            if self.fail_event_stats:
                raise RuntimeError("ClickHouse no disponible")
            return FakeResult([tuple(r) for r in self.event_stats_rows])
        raise AssertionError(f"consulta inesperada en FakeClickHouse: {flat}")

    def command(self, sql: str, **_: Any) -> None:
        joined = " ".join(sql.split())
        self.commands.append(joined)
        upper = joined.upper()
        if "ADD COLUMN IF NOT EXISTS" in upper:
            if "SIEM.EVENTS" in upper:
                col = joined.split("ADD COLUMN IF NOT EXISTS", 1)[1].strip().split()[0]
                self.columns["events"].add(col)
                if col == "query_redacted":
                    self.ddl = self.ddl + " query_redacted String DEFAULT ''"
            elif "SIEM.DAILY_STATS" in upper:
                col = joined.split("ADD COLUMN IF NOT EXISTS", 1)[1].strip().split()[0]
                self.columns["daily_stats"].add(col)
        elif "MODIFY COLUMN QUERY_REDACTED TTL" in upper:
            self.ddl = self.ddl + " query_redacted String DEFAULT '' TTL toDateTime(datetime) + INTERVAL 30 DAY"
        elif "CREATE TABLE IF NOT EXISTS SIEM.HTTP_AGG_HOURLY" in upper:
            self.http_agg_created = True

    # Utilidades para los tests
    def inserts_of(self, table: str) -> list[tuple[list[tuple], list[str]]]:
        return [(rows, cols) for (t, rows, cols) in self.inserted if t == table]

    def single_insert(self, table: str) -> tuple[list[tuple], list[str]]:
        data = self.inserts_of(table)
        assert len(data) == 1, f"se esperaba exactamente un INSERT en {table}, hay {len(data)}"
        return data[0]


class FakeCloudflareApi:
    """Sustituto de CloudflareApi. Filtra por ventana como la API real."""

    def __init__(self, zones: list[dict[str, Any]] | None = None) -> None:
        self.zones = list(zones or [])
        self.firewall: dict[str, Any] = {}  # zone_id -> list[event] | callable(since, until, limit)
        self.http_requests: dict[tuple[str, date], Any] = {}  # (zone_id, day) -> int | Exception
        self.firewall_calls: list[dict[str, Any]] = []
        self.http_calls: list[tuple[str, datetime, datetime]] = []
        self.http_hourly: dict[str, Any] = {}

    def list_zones(self) -> list[dict[str, Any]]:
        return list(self.zones)

    def fetch_firewall(self, zone_id: str, since: datetime, until: datetime, limit: int,
                       *, fields: Any = None, allow_cursor: bool = False) -> list[dict[str, Any]]:
        return self.fetch_firewall_detailed(
            zone_id, since, until, limit, fields=fields, allow_cursor=allow_cursor,
        ).rows

    def fetch_firewall_detailed(self, zone_id: str, since: datetime, until: datetime, limit: int,
                                *, fields: Any = None, allow_cursor: bool = False) -> Any:
        from ingest.cf_poller import FetchResult

        self.firewall_calls.append({
            "zone_id": zone_id, "since": since, "until": until, "limit": limit, "fields": fields,
            "allow_cursor": allow_cursor,
        })
        value = self.firewall.get(zone_id, [])
        if callable(value):
            try:
                out = value(since, until, limit, fields=fields)
            except TypeError:
                try:
                    out = value(since, until, limit)
                except TypeError:
                    out = value(since, until)
            if isinstance(out, FetchResult):
                return out
            if isinstance(out, dict):
                return FetchResult(**out)
            rows = list(out or [])
        else:
            rows = [ev for ev in value if since <= parse_dt(ev["datetime"]) < until]
        intervals = []
        for ev in rows:
            try:
                intervals.append(max(1, int(ev.get("sampleInterval") or 1)))
            except (TypeError, ValueError):
                intervals.append(1)
        return FetchResult(rows=rows[:limit] if limit else rows,
                           max_sample_interval=max(intervals, default=1))

    def fetch_http_requests(self, zone_id: str, day_start: datetime, day_end: datetime) -> int:
        self.http_calls.append((zone_id, day_start, day_end))
        value = self.http_requests.get((zone_id, day_start.date()), 0)
        if isinstance(value, Exception):
            raise value
        return int(value)

    def fetch_http_hourly(self, zone_id: str, since: datetime, until: datetime, *,
                          dims: Any = None, limit: int = 10000,
                          time_field: str = "datetime") -> Any:
        from ingest.cf_poller import HttpGroupsResult

        value = getattr(self, "http_hourly", {}).get(zone_id, [])
        if callable(value):
            try:
                out = value(since, until, dims, time_field=time_field)
            except TypeError:
                try:
                    out = value(since, until, dims)
                except TypeError:
                    out = value(since, until)
            if isinstance(out, HttpGroupsResult):
                return out
            if isinstance(out, dict):
                return HttpGroupsResult(**out)
            return HttpGroupsResult(rows=list(out or []))
        if isinstance(value, HttpGroupsResult):
            return value
        if isinstance(value, dict):
            return HttpGroupsResult(**value)
        return HttpGroupsResult(rows=list(value or []))


@pytest.fixture
def cfg() -> dict[str, Any]:
    return {
        "general": {"timezone": "Europe/Madrid", "retention_raw_days": 90},
        "tenancy": {
            "default_tenant": "alex-proyectos",
            "zone_tenant_map": {"client.example": "cliente-x"},
        },
        "cloudflare": {
            "poll_interval_min": 15,
            "fetch_limit": 1000,
            "datasets": ["firewall", "http_agg"],
            "lookback_hours": 24,
            "overlap_minutes": 10,
            "daily_stats_refresh_days": 2,
        },
    }


@pytest.fixture
def session(tmp_path) -> Session:
    engine = get_engine(tmp_path / "siem-test.db")
    init_db(engine)
    with Session(engine) as s:
        yield s
