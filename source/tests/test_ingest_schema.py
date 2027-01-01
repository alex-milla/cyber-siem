"""Tests del esquema ClickHouse aditivo, TTL de columna y tabla http_agg opcional."""
from __future__ import annotations

from pathlib import Path

from ingest import cf_poller
from ingest.schema import (
    EVENTS_COLUMNS,
    EVENTS_V2_COLUMNS,
    HTTP_AGG_HOURLY_DDL,
    QUERY_COLUMN_TTL_DAYS,
    ensure_clickhouse_schema,
    ensure_http_agg_schema,
    table_ttl_matches,
)
from tests.conftest import FakeClickHouse


def test_ensure_schema_anade_columnas_v2_ttl_columna_y_challenged_idempotente():
    ch = FakeClickHouse()
    res = ensure_clickhouse_schema(ch)
    added = res["added"]
    assert "query_redacted" in added and "event_hash" in added and "daily_stats.challenged" in added
    assert res["query_ttl_applied"] is True
    assert "method" not in added and "status" not in added  # ya existían
    assert "host" in ch.columns["events"] and "event_hash" in ch.columns["events"]
    assert "challenged" in ch.columns["daily_stats"]
    assert any("ADD COLUMN IF NOT EXISTS host" in c for c in ch.commands)
    assert any(
        f"MODIFY COLUMN query_redacted TTL toDateTime(datetime) + INTERVAL {QUERY_COLUMN_TTL_DAYS} DAY" in c
        for c in ch.commands
    )
    n = len(ch.commands)
    res2 = ensure_clickhouse_schema(ch)
    assert res2["added"] == [] and res2["query_ttl_applied"] is False
    assert len(ch.commands) == n  # idempotente


def test_apply_retention_no_confunde_ttl_de_columna_con_ttl_de_tabla():
    ch = FakeClickHouse()
    ch.ddl = (
        "CREATE TABLE siem.events (datetime DateTime, query_redacted String "
        "TTL toDateTime(datetime) + toIntervalDay(30)) ENGINE = MergeTree "
        "ORDER BY (zone_id) TTL toDateTime(datetime) + toIntervalDay(90)"
    )
    cf_poller.apply_retention(ch, {"general": {"retention_raw_days": 90}})
    assert ch.commands == []
    # Si se pide retención de tabla 30, el TTL de query_redacted no debe dar falso positivo.
    cf_poller.apply_retention(ch, {"general": {"retention_raw_days": 30}})
    assert ch.commands == [
        "ALTER TABLE siem.events MODIFY TTL toDateTime(datetime) + INTERVAL 30 DAY"
    ]
    assert table_ttl_matches(ch.ddl, 90) and not table_ttl_matches(ch.ddl, 30)


def test_http_agg_solo_se_crea_si_hay_dimensiones_utiles():
    ch = FakeClickHouse()
    assert ensure_http_agg_schema(ch, {"host": False, "method": False, "status": False, "country": False, "path": True}) is False
    assert ch.commands == [] and ch.http_agg_created is False
    assert ensure_http_agg_schema(ch, {"host": True}) is True
    assert ch.http_agg_created is True
    assert "http_agg_hourly" in HTTP_AGG_HOURLY_DDL and "TTL hour + INTERVAL 180 DAY" in HTTP_AGG_HOURLY_DDL


def test_sql_init_incluye_columnas_v2_y_ttl():
    sql = (Path(__file__).resolve().parents[1] / "sql" / "init_clickhouse.sql").read_text(encoding="utf-8")
    for name, _ddl in EVENTS_V2_COLUMNS:
        assert name in sql
    assert "query_redacted String DEFAULT '' TTL toDateTime(datetime) + INTERVAL 30 DAY" in sql
    assert "challenged" in sql and "http_agg_hourly" in sql
    # method/status existen una sola vez en CREATE TABLE events
    assert sql.count("method       LowCardinality(String)") == 1
    assert sql.count("status       UInt16") == 1
    assert len(EVENTS_COLUMNS) == 38
