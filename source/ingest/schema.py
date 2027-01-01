"""Esquema ClickHouse de la ingesta v2 (aditivo e idempotente).

`ensure_clickhouse_schema()` se ejecuta al inicio de cada pasada del poller:
- añade columnas v2 que falten a `siem.events` (`ADD COLUMN IF NOT EXISTS`),
- añade `challenged` a `siem.daily_stats`,
- aplica el TTL de columna de `query_redacted` (30 días) sin tocar el TTL de tabla.
La tabla opcional `siem.http_agg_hourly` solo se crea cuando la matriz de campos
confirma dimensiones útiles.
"""
from __future__ import annotations

import logging
import re
from typing import Any

logger = logging.getLogger("siem.poller.schema")

QUERY_COLUMN_TTL_DAYS = 30

# Orden exacto de columnas que inserta el poller. Es aditivo respecto a v1: las
# columnas nuevas van al final para mantener compatibilidad con filas antiguas.
EVENTS_COLUMNS: list[str] = [
    "tenant_id", "zone_id", "datetime", "event_type", "client_ip", "asn",
    "asn_name", "country", "method", "path", "user_agent", "status",
    "action", "rule_id", "cf_ray",
    # Fase 1 (ingesta v2)
    "host", "query_redacted", "query_hash", "query_keys", "protocol", "scheme",
    "origin_status", "source", "ruleset_id", "rule_description", "referer_host",
    "referer_path", "ip_class", "colo", "sample_interval", "kind",
    "path_template", "path_category", "ua_family", "ua_tool", "ip_prefix",
    "payload_flags", "event_hash",
]

# Columnas nuevas de siem.events que NO existían antes de v2. `method` y `status`
# ya existen y solo se rellenan (no deben ir en esta lista).
EVENTS_V2_COLUMNS: list[tuple[str, str]] = [
    ("host", "LowCardinality(String) DEFAULT ''"),
    ("query_redacted", "String DEFAULT ''"),
    ("query_hash", "String DEFAULT ''"),
    ("query_keys", "Array(String) DEFAULT []"),
    ("protocol", "LowCardinality(String) DEFAULT ''"),
    ("scheme", "LowCardinality(String) DEFAULT ''"),
    ("origin_status", "UInt16 DEFAULT 0"),
    ("source", "LowCardinality(String) DEFAULT ''"),
    ("ruleset_id", "LowCardinality(String) DEFAULT ''"),
    ("rule_description", "String DEFAULT ''"),
    ("referer_host", "String DEFAULT ''"),
    ("referer_path", "String DEFAULT ''"),
    ("ip_class", "LowCardinality(String) DEFAULT ''"),
    ("colo", "LowCardinality(String) DEFAULT ''"),
    ("sample_interval", "UInt32 DEFAULT 1"),
    ("kind", "LowCardinality(String) DEFAULT ''"),
    ("path_template", "String DEFAULT ''"),
    ("path_category", "LowCardinality(String) DEFAULT ''"),
    ("ua_family", "LowCardinality(String) DEFAULT ''"),
    ("ua_tool", "LowCardinality(String) DEFAULT ''"),
    ("ip_prefix", "String DEFAULT ''"),
    ("payload_flags", "Array(String) DEFAULT []"),
    ("event_hash", "String DEFAULT ''"),
]

HTTP_AGG_HOURLY_DDL = """
CREATE TABLE IF NOT EXISTS siem.http_agg_hourly (
    hour        DateTime('UTC'),
    tenant_id   UInt32,
    zone_id     LowCardinality(String),
    host        LowCardinality(String) DEFAULT '',
    method      LowCardinality(String) DEFAULT '',
    status      UInt16 DEFAULT 0,
    country     LowCardinality(FixedString(2)) DEFAULT '',
    requests    UInt64,
    updated_at  DateTime DEFAULT now()
) ENGINE = ReplacingMergeTree(updated_at)
ORDER BY (hour, zone_id, tenant_id, host, method, status, country)
TTL hour + INTERVAL 180 DAY
"""


def _existing_columns(ch: Any, table: str) -> set[str]:
    res = ch.query(
        "SELECT name FROM system.columns WHERE database = 'siem' AND table = {table:String}",
        parameters={"table": table},
    )
    return {str(row[0]) for row in (res.result_rows or []) if row and row[0]}


def _show_create(ch: Any, table: str) -> str:
    rows = ch.query(f"SHOW CREATE TABLE {table}").result_rows
    if not rows:
        raise RuntimeError(f"no se pudo leer la definición de {table}")
    return str(rows[0][0])


def _has_query_column_ttl(ddl: str, days: int = QUERY_COLUMN_TTL_DAYS) -> bool:
    """True si `query_redacted` ya tiene TTL de columna de `days` días."""
    pattern = re.compile(r"query_redacted\b[^,]*?(?:INTERVAL\s+%d\s+DAY|toIntervalDay\(%d\))" % (days, days), re.S)
    return bool(pattern.search(ddl))


def _has_table_ttl(ddl: str, days: int) -> bool:
    """Detecta el TTL de TABLA (fuera del paréntesis de columnas), no el de columna."""
    # El TTL de tabla aparece después del cierre de columnas + ENGINE (no dentro
    # de la definición de una columna como query_redacted).
    match = re.search(r"\)\s*ENGINE\b.*$", ddl, re.S | re.I)
    tail = match.group(0) if match else ddl[ddl.rfind(")") + 1:]
    return bool(re.search(r"(?:INTERVAL\s+%d\s+DAY|toIntervalDay\(%d\))" % (days, days), tail))


def ensure_events_schema(ch: Any) -> dict[str, Any]:
    """Añade columnas v2 y TTL de columna a `siem.events` (idempotente)."""
    existing = _existing_columns(ch, "events")
    if not existing:
        raise RuntimeError(
            "esquema ClickHouse no inicializado: falta o falla siem.events. "
            "Ejecuta sql/init_clickhouse.sql"
        )
    added: list[str] = []
    for name, ddl_type in EVENTS_V2_COLUMNS:
        if name in existing:
            continue
        ch.command(f"ALTER TABLE siem.events ADD COLUMN IF NOT EXISTS {name} {ddl_type}")
        added.append(name)
    ddl = _show_create(ch, "siem.events")
    ttl_applied = False
    if not _has_query_column_ttl(ddl, QUERY_COLUMN_TTL_DAYS):
        ch.command(
            "ALTER TABLE siem.events MODIFY COLUMN query_redacted TTL "
            f"toDateTime(datetime) + INTERVAL {QUERY_COLUMN_TTL_DAYS} DAY"
        )
        ttl_applied = True
    return {"added_columns": added, "query_ttl_applied": ttl_applied}


def ensure_daily_stats_schema(ch: Any) -> dict[str, Any]:
    """Añade `challenged` a `siem.daily_stats` si falta (aditivo)."""
    existing = _existing_columns(ch, "daily_stats")
    if not existing:
        raise RuntimeError(
            "esquema ClickHouse no inicializado: falta o falla siem.daily_stats. "
            "Ejecuta sql/init_clickhouse.sql"
        )
    if "challenged" in existing:
        return {"added_columns": []}
    ch.command("ALTER TABLE siem.daily_stats ADD COLUMN IF NOT EXISTS challenged UInt64 DEFAULT 0")
    return {"added_columns": ["challenged"]}


def ensure_clickhouse_schema(ch: Any, *, log: logging.Logger = logger) -> dict[str, Any]:
    """Migración ClickHouse aditiva ejecutada al arrancar el poller."""
    events = ensure_events_schema(ch)
    stats = ensure_daily_stats_schema(ch)
    added = list(events["added_columns"]) + [f"daily_stats.{c}" for c in stats["added_columns"]]
    if added:
        log.info("[poller] esquema ClickHouse actualizado: %s", ", ".join(added))
    if events["query_ttl_applied"]:
        log.info("[poller] TTL de columna query_redacted aplicado (%d días)", QUERY_COLUMN_TTL_DAYS)
    return {"added": added, "query_ttl_applied": events["query_ttl_applied"]}


def ensure_http_agg_schema(ch: Any, dims: dict[str, bool] | None = None) -> bool:
    """Crea `siem.http_agg_hourly` solo si la matriz confirma dimensiones útiles."""
    usable = any(bool((dims or {}).get(k)) for k in ("host", "method", "status", "country"))
    if not usable:
        return False
    ch.command(HTTP_AGG_HOURLY_DDL)
    return True


def table_ttl_matches(ddl: str, days: int) -> bool:
    """Utilidad pública para que `apply_retention()` no confunda TTL de columna y tabla."""
    return _has_table_ttl(ddl, days)
