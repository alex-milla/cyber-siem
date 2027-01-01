"""Consultas ClickHouse de la consola: eventos, KPIs y series diarias.

Todas las funciones reciben el cliente de ClickHouse como primer argumento
(la inyección se hace en `app.deps.get_ch`) y limitan siempre por `zone_id`
del ámbito visible del usuario.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from typing import Any

from app.timeutils import ch_param, ensure_utc, utcnow

logger = logging.getLogger("siem.web")

MAX_RANGE_DAYS = 31
DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 200
SERIES_MAX_DAYS = 90

# Acciones conocidas del WAF de Cloudflare (el filtro admite cualquier valor
# que llegue por query string, esto solo alimenta el desplegable).
ACTIONS = [
    "block",
    "managed_challenge",
    "challenge",
    "jschallenge",
    "allow",
    "log",
    "skip",
    "connection_close",
]

EVENT_COLUMNS = [
    "datetime", "zone_id", "client_ip", "asn", "asn_name", "country",
    "method", "path", "status", "action", "rule_id", "user_agent",
    # Ingesta v2 (aditivo; vacíos en eventos v1 -> "sin dato (ingesta v1)")
    "host", "query_redacted", "protocol", "scheme", "origin_status", "source",
    "path_template", "path_category", "ua_family", "ua_tool",
]

EVENT_SELECT_SQL = (
    "SELECT datetime, zone_id, client_ip, asn, asn_name, country, "
    "method, path, status, action, rule_id, user_agent, "
    "host, query_redacted, protocol, scheme, origin_status, source, "
    "path_template, path_category, ua_family, ua_tool FROM siem.events"
)

DAILY_SERIES_SQL = """
SELECT day,
       sum(requests) AS requests,
       sum(blocked) AS blocked,
       sum(unique_ips) AS unique_ips,
       sum(threats) AS threats
FROM siem.daily_stats FINAL
WHERE day >= {day_from:Date}
  AND day <= {day_to:Date}
  AND zone_id IN {zones:Array(String)}
GROUP BY day
ORDER BY day
"""

DAILY_SUMMARY_SQL = """
SELECT sum(requests) AS requests,
       sum(blocked) AS blocked,
       sum(unique_ips) AS unique_ips,
       sum(threats) AS threats
FROM siem.daily_stats FINAL
WHERE day = {day:Date}
  AND zone_id IN {zones:Array(String)}
"""

UNIQUE_IPS_SQL = """
SELECT uniqExact(client_ip)
FROM siem.events
WHERE datetime >= {ts_from:DateTime64(3,'UTC')}
  AND datetime < {ts_to:DateTime64(3,'UTC')}
  AND zone_id IN {zones:Array(String)}
"""


def _zones(zone_ids: list[str] | tuple[str, ...]) -> list[str]:
    return [str(z) for z in zone_ids]


def _empty_day(day: date) -> dict[str, Any]:
    return {
        "day": day,
        "label": day.isoformat(),
        "requests": 0,
        "blocked": 0,
        "unique_ips": 0,
        "threats": 0,
    }


def fetch_daily_series(
    ch: Any,
    zone_ids: list[str],
    days: int = 14,
    today: date | None = None,
) -> list[dict[str, Any]]:
    """Serie diaria (rellena con ceros los días sin datos) para el dashboard."""
    days = max(1, min(int(days), SERIES_MAX_DAYS))
    today = today or utcnow().date()
    first = today - timedelta(days=days - 1)
    by_day: dict[date, dict[str, Any]] = {}
    zones = _zones(zone_ids)
    if zones:
        res = ch.query(
            DAILY_SERIES_SQL,
            parameters={"day_from": first, "day_to": today, "zones": zones},
        )
        for row in res.result_rows or []:
            d = row[0]
            if isinstance(d, datetime):
                d = d.date()
            by_day[d] = {
                "requests": int(row[1] or 0),
                "blocked": int(row[2] or 0),
                "unique_ips": int(row[3] or 0),
                "threats": int(row[4] or 0),
            }
    out: list[dict[str, Any]] = []
    for offset in range(days):
        d = first + timedelta(days=offset)
        item = _empty_day(d)
        item.update(by_day.get(d, {}))
        out.append(item)
    return out


def fetch_today_summary(ch: Any, zone_ids: list[str], today: date | None = None) -> dict[str, int]:
    """KPIs de hoy (UTC): requests/blocked/threats de daily_stats + IPs únicas exactas."""
    today = today or utcnow().date()
    zones = _zones(zone_ids)
    summary = {"requests": 0, "blocked": 0, "unique_ips": 0, "threats": 0}
    if not zones:
        return summary
    res = ch.query(DAILY_SUMMARY_SQL, parameters={"day": today, "zones": zones})
    rows = res.result_rows or []
    if rows:
        row = rows[0]
        summary["requests"] = int(row[0] or 0)
        summary["blocked"] = int(row[1] or 0)
        summary["threats"] = int(row[3] or 0)

    start = datetime.combine(today, time.min, tzinfo=timezone.utc)
    end = start + timedelta(days=1)
    res_u = ch.query(
        UNIQUE_IPS_SQL,
        parameters={"ts_from": ch_param(start), "ts_to": ch_param(end), "zones": zones},
    )
    rows_u = res_u.result_rows or []
    if rows_u:
        summary["unique_ips"] = int(rows_u[0][0] or 0)
    return summary


@dataclass
class EventFilters:
    date_from: date
    date_to: date
    zone_ids: list[str]
    ip: str = ""
    path: str = ""
    action: str = ""

    @property
    def start(self) -> datetime:
        return datetime.combine(self.date_from, time.min, tzinfo=timezone.utc)

    @property
    def end(self) -> datetime:
        # Exclusivo: medianoche del día siguiente a date_to.
        return datetime.combine(self.date_to + timedelta(days=1), time.min, tzinfo=timezone.utc)


def _event_where(filters: EventFilters) -> tuple[str, dict[str, Any]]:
    clauses = [
        "datetime >= {ts_from:DateTime64(3,'UTC')}",
        "datetime < {ts_to:DateTime64(3,'UTC')}",
        "zone_id IN {zones:Array(String)}",
    ]
    params: dict[str, Any] = {
        "ts_from": ch_param(filters.start),
        "ts_to": ch_param(filters.end),
        "zones": _zones(filters.zone_ids),
    }
    if filters.ip:
        clauses.append("client_ip = {ip:String}")
        params["ip"] = filters.ip
    if filters.path:
        clauses.append("positionCaseInsensitiveUTF8(path, {path:String}) > 0")
        params["path"] = filters.path
    if filters.action:
        clauses.append("action = {action:String}")
        params["action"] = filters.action
    return " AND ".join(clauses), params


def event_row_to_dict(row: Any) -> dict[str, Any]:
    item = dict(zip(EVENT_COLUMNS, row))
    dt = item.get("datetime")
    if isinstance(dt, datetime):
        item["datetime"] = ensure_utc(dt)
    return item


def search_events(
    ch: Any,
    filters: EventFilters,
    page: int = 1,
    page_size: int = DEFAULT_PAGE_SIZE,
) -> dict[str, Any]:
    """Busca eventos en `siem.events` con filtros y paginación."""
    page_size = max(1, min(int(page_size), MAX_PAGE_SIZE))
    page = max(1, int(page))
    if not filters.zone_ids:
        return {"items": [], "total": 0, "page": 1, "pages": 0, "page_size": page_size}

    where, params = _event_where(filters)
    count_res = ch.query(f"SELECT count() FROM siem.events WHERE {where}", parameters=params)
    count_rows = count_res.result_rows or []
    total = int(count_rows[0][0] or 0) if count_rows else 0
    pages = (total + page_size - 1) // page_size if total else 0
    if pages and page > pages:
        page = pages
    offset = (page - 1) * page_size
    items: list[dict[str, Any]] = []
    if total:
        sql = (
            f"{EVENT_SELECT_SQL} WHERE {where} "
            f"ORDER BY datetime DESC, cf_ray DESC LIMIT {page_size} OFFSET {offset}"
        )
        rows = ch.query(sql, parameters=params).result_rows or []
        items = [event_row_to_dict(r) for r in rows]
    return {"items": items, "total": total, "page": page, "pages": pages, "page_size": page_size}


# --------------------------------------------------------------------------- formateo JSON


def iso_utc(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return ensure_utc(value).strftime("%Y-%m-%dT%H:%M:%SZ")
    return str(value)


def event_to_json(item: dict[str, Any], zone_domains: dict[str, str]) -> dict[str, Any]:
    out = dict(item)
    out["datetime"] = iso_utc(item.get("datetime"))
    out["domain"] = zone_domains.get(str(item.get("zone_id") or ""), "")
    return out
