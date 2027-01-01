"""Poller de Cloudflare Analytics (GraphQL) -> ClickHouse. Una pasada por invocación.

Uso:
  python -m ingest.cf_poller                 # pasada normal
  python -m ingest.cf_poller --dry-run       # lee la API sin escribir en BD
  python -m ingest.cf_poller --probe-fields [--zone DOMINIO]   # fase 0 (solo lectura)
  python -m ingest.cf_poller --backfill-hours N                # reingesta sin mover checkpoint

Garantías de la ingesta v2:
  - Paginación sin pérdidas: si una página llega llena se divide la ventana por
    mitades hasta 1 s; en 1 s lleno se intenta cursor (datetime, rayName) y, si la
    API no lo permite o se agota el presupuesto de subventanas, se registra
    truncamiento explícito y NO se avanza el checkpoint.
  - Dedupe por cf_ray y, si no hay rayName, por event_hash.
  - Salud por zona en SQLite (`poll_run`): descargados, insertados, omitidos,
    truncado, muestreo, retraso, hueco y error.
  - Zonas desaparecidas del token se marcan `active=false` (no se borran).
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import random
import sys
import time
from dataclasses import dataclass, field
from datetime import date, datetime, time as dtime, timedelta, timezone
from typing import Any, Callable

import httpx
from sqlmodel import select

from app.db import get_clickhouse_client, get_sqlite_session, upsert_zone
from app.migrations import ensure_schema
from app.models import PollRun, PollState, Zone
from app.timeutils import ch_param, ensure_utc, iso_z, utcnow
from config_loader import load_config
from ingest import derive
from ingest.fields import (
    FW_BASE_FIELDS,
    HTTP_CANDIDATE_DIMENSIONS,
    cursor_supported,
    http_dimensions,
    http_time_field,
    load_availability,
    write_availability,
    zone_fields,
)
from ingest.probe import probe_all, summary_lines
from ingest.schema import (
    EVENTS_COLUMNS,
    ensure_clickhouse_schema,
    ensure_http_agg_schema,
    table_ttl_matches,
)

logger = logging.getLogger("siem.poller")

ZONES_URL = "https://api.cloudflare.com/client/v4/zones"
GRAPHQL_URL = "https://api.cloudflare.com/client/v4/graphql"
RETRY_STATUS = frozenset({429, 500, 502, 503, 504})

EVENTS_TABLE = "siem.events"
DAILY_STATS_TABLE = "siem.daily_stats"
HTTP_AGG_TABLE = "siem.http_agg_hourly"
DAILY_STATS_COLUMNS = [
    "day", "tenant_id", "zone_id", "requests", "blocked", "unique_ips",
    "threats", "challenged", "updated_at",
]
HTTP_AGG_COLUMNS = [
    "hour", "tenant_id", "zone_id", "host", "method", "status", "country",
    "requests", "updated_at",
]

FW_QUERY_FIELDS = tuple(FW_BASE_FIELDS)
DEFAULT_PAGINATION_BUDGET = 512
DEFAULT_RETENTION_HOURS = 31 * 24  # retención de datasets adaptativos de Cloudflare


def build_fw_query(fields: tuple[str, ...] | list[str]) -> str:
    """Query GraphQL de firewallEventsAdaptive con el subconjunto de campos de la zona."""
    selection = "\n        ".join(fields)
    return (
        "query($zone: string, $since: Time, $until: Time, $limit: Int) {\n"
        "  viewer {\n"
        "    zones(filter: {zoneTag: $zone}) {\n"
        "      firewallEventsAdaptive(\n"
        "        filter: {datetime_geq: $since, datetime_lt: $until}\n"
        "        limit: $limit\n"
        "        orderBy: [datetime_ASC]\n"
        "      ) {\n        " + selection + "\n      }\n"
        "    }\n"
        "  }\n"
        "}\n"
    )


def build_fw_cursor_query(fields: tuple[str, ...] | list[str]) -> str:
    """Query de cursor compuesto (datetime, rayName) para una subventana de 1 s."""
    selection = "\n        ".join(fields)
    return (
        "query($zone: string, $since: Time, $until: Time, $limit: Int, $ray: String) {\n"
        "  viewer {\n"
        "    zones(filter: {zoneTag: $zone}) {\n"
        "      firewallEventsAdaptive(\n"
        "        filter: {datetime_geq: $since, datetime_lt: $until, rayName_gt: $ray}\n"
        "        limit: $limit\n"
        "        orderBy: [datetime_ASC, rayName_ASC]\n"
        "      ) {\n        " + selection + "\n      }\n"
        "    }\n"
        "  }\n"
        "}\n"
    )


FW_QUERY = build_fw_query(FW_QUERY_FIELDS)

# httpRequestsAdaptiveGroups NO está disponible en plan Free con httpRequests1mGroups;
# httpRequestsAdaptiveGroups sí (todos los planes, hasta 31 días).
HTTP_AGG_QUERY = """
query($zone: string, $since: Time, $until: Time) {
  viewer {
    zones(filter: {zoneTag: $zone}) {
      httpRequestsAdaptiveGroups(
        filter: {datetime_geq: $since, datetime_lt: $until}
        limit: 1
      ) {
        count
      }
    }
  }
}
"""

EXISTING_KEYS_SQL = """
SELECT cf_ray, event_hash FROM siem.events
WHERE zone_id = {zone_id:String}
  AND datetime >= {since:DateTime64(3,'UTC')}
  AND datetime < {until:DateTime64(3,'UTC')}
  AND (cf_ray != '' OR event_hash != '')
"""

# Métricas diarias derivadas de los eventos de firewall ya ingeridos.
#   threats    = total de eventos de firewall del día
#   blocked    = eventos con action en ('block', 'connection_close')
#   challenged = eventos con action de challenge de Cloudflare
#   unique_ips = IPs únicas (IPv4 + IPv6) vistas en eventos de firewall
EVENT_DAILY_SQL = """
SELECT toDate(datetime) AS day,
       any(tenant_id) AS tenant_id,
       zone_id,
       count() AS threats,
       countIf(action IN ('block', 'connection_close')) AS blocked,
       uniqExact(client_ip) AS unique_ips,
       countIf(action IN ('managed_challenge', 'challenge', 'jschallenge')) AS challenged
FROM siem.events
WHERE datetime >= {since:DateTime64(3,'UTC')}
  AND datetime < {until:DateTime64(3,'UTC')}
GROUP BY day, zone_id
"""


class CloudflareApiError(RuntimeError):
    """Error devuelto por la API de Cloudflare (HTTP, success=false o errors de GraphQL)."""


@dataclass
class FetchResult:
    """Resultado de una descarga de firewall (con estado de completitud)."""

    rows: list[dict[str, Any]] = field(default_factory=list)
    truncated: bool = False
    max_sample_interval: int = 1
    warnings: list[str] = field(default_factory=list)


@dataclass
class HttpGroupsResult:
    """Resultado de grupos HTTP (con truncamiento visible si no se pudo agotar)."""

    rows: list[dict[str, Any]] = field(default_factory=list)
    truncated: bool = False
    warnings: list[str] = field(default_factory=list)


class _PaginationBudgetExceeded(Exception):
    pass


class _CursorUnsupported(Exception):
    pass


_AUTH_ERROR_TOKENS = (
    "unauthorized", "not authenticated", "authentication", "invalid api key",
    "http 401", "http 403", "forbidden", "invalid token", "token invalid",
    "token expired", "api key inválida", "api key invalida",
)


def _cursor_error_is_auth(exc: BaseException) -> bool:
    """True si el fallo del cursor es de autenticación (no debe tratarse como no soportado)."""
    low = str(exc).lower()
    return any(tok in low for tok in _AUTH_ERROR_TOKENS)


def _parse_dt(value: str) -> datetime:
    """Parsea un datetime ISO-8601 de Cloudflare (p. ej. 2026-12-25T00:07:26Z) a UTC aware."""
    return ensure_utc(datetime.fromisoformat(value.replace("Z", "+00:00")))


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _clamp_u16(value: Any) -> int:
    n = _as_int(value, 0)
    return max(0, min(65535, n))


def _event_key(row: dict[str, Any]) -> Any:
    ray = str(row.get("rayName") or "")
    if ray:
        return ("ray", ray)
    return (
        "tuple",
        row.get("datetime"), row.get("clientIp"), row.get("clientRequestHTTPHost"),
        row.get("clientRequestPath"), row.get("clientRequestQuery"), row.get("action"),
        row.get("ruleId"),
    )


def normalize(
    ev: dict[str, Any],
    tenant_id: int,
    zone_id: str,
    warnings: list[str] | None = None,
) -> tuple:
    """Normaliza un evento de firewallEventsAdaptive a la fila de `siem.events`.

    El orden de la tupla coincide con `EVENTS_COLUMNS` (v1 + v2). La query se
    redacta SIEMPRE antes de guardarla; el campo `path` nunca incluye query.
    """
    raw_dt = ev.get("datetime") or ""
    dt = _parse_dt(raw_dt) if raw_dt else datetime(1970, 1, 1, tzinfo=timezone.utc)
    country, unknown_country = derive.normalize_country(ev.get("clientCountryName"))
    if unknown_country and warnings is not None:
        msg = f"País desconocido redactado a XX: {unknown_country!r}"
        if msg not in warnings and len(warnings) < 20:
            warnings.append(msg)
    asn = max(0, _as_int(ev.get("clientAsn")))
    raw_path = derive.clean_path(str(ev.get("clientRequestPath") or ""))
    query_redacted, query_hash, query_keys = derive.redact_query(str(ev.get("clientRequestQuery") or ""))
    host = str(ev.get("clientRequestHTTPHost") or "").strip().lower()[:255]
    user_agent = str(ev.get("userAgent") or "")
    ua_family, ua_tool = derive.classify_ua(user_agent)
    path_template = derive.normalize_path(raw_path)
    path_category = derive.classify_path(path_template, query_keys)
    payload_flags = derive.payload_flags(raw_path, query_redacted)
    method = str(ev.get("clientRequestHTTPMethodName") or "").strip().upper()[:16]
    protocol = str(ev.get("clientRequestHTTPProtocol") or "").strip().upper()[:20]
    scheme = str(ev.get("clientRequestScheme") or "").strip().lower()[:10]
    status = _clamp_u16(ev.get("edgeResponseStatus"))
    origin_status = _clamp_u16(ev.get("originResponseStatus"))
    action = str(ev.get("action") or "")
    rule_id = str(ev.get("ruleId") or "")
    ray = str(ev.get("rayName") or "")
    ip = str(ev.get("clientIp") or "").strip()
    sample_interval = max(1, _as_int(ev.get("sampleInterval"), 1) or 1)
    referer_host = str(ev.get("clientRefererHost") or "").strip().lower()[:255]
    referer_path = derive.clean_path(str(ev.get("clientRefererPath") or ""))
    ev_hash = derive.event_hash(zone_id, dt, ip, host, raw_path, query_hash, action, rule_id)
    values = {
        "tenant_id": int(tenant_id),
        "zone_id": str(zone_id),
        "datetime": dt,
        "event_type": 1,
        "client_ip": ip,
        "asn": asn,
        "asn_name": str(ev.get("clientASNDescription") or ""),
        "country": country,
        "method": method,
        "path": raw_path,
        "user_agent": user_agent,
        "status": status,
        "action": action,
        "rule_id": rule_id,
        "cf_ray": ray,
        "host": host,
        "query_redacted": query_redacted,
        "query_hash": query_hash,
        "query_keys": query_keys,
        "protocol": protocol,
        "scheme": scheme,
        "origin_status": origin_status,
        "source": str(ev.get("source") or ""),
        "ruleset_id": str(ev.get("rulesetId") or ""),
        "rule_description": str(ev.get("description") or ""),
        "referer_host": referer_host,
        "referer_path": referer_path,
        "ip_class": str(ev.get("clientIPClass") or ""),
        "colo": str(ev.get("edgeColoName") or ""),
        "sample_interval": sample_interval,
        "kind": str(ev.get("kind") or ""),
        "path_template": path_template,
        "path_category": path_category,
        "ua_family": ua_family,
        "ua_tool": ua_tool,
        "ip_prefix": derive.ip_prefix(ip),
        "payload_flags": payload_flags,
        "event_hash": ev_hash,
    }
    return tuple(values[name] for name in EVENTS_COLUMNS)


class CloudflareApi:
    """Cliente mínimo de la API de Cloudflare con reintentos y backoff."""

    def __init__(
        self,
        token: str,
        *,
        client: httpx.Client | None = None,
        attempts: int = 3,
        backoff_base: float = 1.0,
        timeout: float = 60.0,
        sleep: Callable[[float], None] = time.sleep,
        log: logging.Logger = logger,
    ) -> None:
        if not token or token == "change_me":
            raise ValueError("CF_API_TOKEN no configurado")
        self.token = token
        self._client = client or httpx.Client(timeout=timeout)
        self._owns_client = client is None
        self.attempts = max(1, int(attempts))
        self.backoff_base = max(0.0, float(backoff_base))
        self.sleep = sleep
        self.log = log

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> "CloudflareApi":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"}

    def _delay(self, attempt: int, resp: httpx.Response | None) -> float:
        if resp is not None:
            retry_after = resp.headers.get("Retry-After")
            if retry_after:
                try:
                    return min(float(retry_after), 30.0)
                except ValueError:
                    pass
        return self.backoff_base * (2 ** (attempt - 1)) + random.uniform(0, 0.25)

    def _request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        last_exc: Exception | None = None
        for attempt in range(1, self.attempts + 1):
            try:
                resp = self._client.request(method, url, headers=self._headers(), **kwargs)
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt < self.attempts:
                    wait = self._delay(attempt, None)
                    self.log.warning(
                        "[cf] %s: error de red (%s); reintento %d/%d en %.1fs",
                        url, exc, attempt, self.attempts - 1, wait,
                    )
                    self.sleep(wait)
                    continue
                raise
            if resp.status_code in RETRY_STATUS and attempt < self.attempts:
                wait = self._delay(attempt, resp)
                self.log.warning(
                    "[cf] %s: HTTP %d; reintento %d/%d en %.1fs",
                    url, resp.status_code, attempt, self.attempts - 1, wait,
                )
                self.sleep(wait)
                continue
            return resp
        raise last_exc or RuntimeError(f"{method} {url}: solicitud fallida")

    def list_zones(self) -> list[dict[str, Any]]:
        """Todas las zonas visibles para el token (paginado)."""
        zones: list[dict[str, Any]] = []
        page = 1
        while True:
            resp = self._request("GET", ZONES_URL, params={"per_page": 50, "page": page})
            try:
                body = resp.json()
            except ValueError as exc:
                raise CloudflareApiError(f"list_zones: HTTP {resp.status_code}, respuesta no JSON") from exc
            if not isinstance(body, dict) or resp.status_code >= 400 or not body.get("success"):
                detail = _errors_text(body) or f"HTTP {resp.status_code}"
                raise CloudflareApiError(f"list_zones: {detail}")
            result = body.get("result") or []
            zones.extend(result)
            info = body.get("result_info") or {}
            total_pages = _as_int(info.get("total_pages"), 1)
            if page >= total_pages or not result or page >= 100:
                break
            page += 1
        return zones

    def _post_graphql(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        resp = self._request("POST", GRAPHQL_URL, json={"query": query, "variables": variables})
        try:
            body = resp.json()
        except ValueError as exc:
            raise CloudflareApiError(f"GraphQL: HTTP {resp.status_code}, respuesta no JSON") from exc
        errors = body.get("errors") if isinstance(body, dict) else None
        if resp.status_code >= 400 or errors:
            detail = _errors_text(body) or f"HTTP {resp.status_code}"
            raise CloudflareApiError(f"GraphQL: {detail}")
        data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(data, dict):
            raise CloudflareApiError("GraphQL: respuesta sin 'data'")
        return data

    @staticmethod
    def _zone_rows(data: dict[str, Any], dataset: str) -> list[dict[str, Any]]:
        viewer = data.get("viewer") or {}
        zones = viewer.get("zones") or []
        if not zones:
            return []
        return zones[0].get(dataset) or []

    def _post_fw_page(
        self, query: str, variables: dict[str, Any], *, dataset: str = "firewallEventsAdaptive"
    ) -> list[dict[str, Any]]:
        data = self._post_graphql(query, variables)
        return self._zone_rows(data, dataset)

    def fetch_firewall_detailed(
        self,
        zone_id: str,
        since: datetime,
        until: datetime,
        limit: int,
        *,
        fields: tuple[str, ...] | list[str] | None = None,
        allow_cursor: bool = False,
        max_subwindows: int = DEFAULT_PAGINATION_BUDGET,
    ) -> FetchResult:
        """Descarga ``[since, until)`` sin pérdidas o marca truncamiento explícito.

        El cursor compuesto por rayName solo se intenta si `allow_cursor=True`
        (capacidad confirmada por `--probe-fields`).
        """
        fields = tuple(fields or FW_QUERY_FIELDS)
        query = build_fw_query(fields)
        cursor_query = build_fw_cursor_query(fields)
        limit = max(1, int(limit))
        start_all = ensure_utc(since)
        end_all = ensure_utc(until)
        rows: list[dict[str, Any]] = []
        seen: set[Any] = set()
        result = FetchResult()
        requests_made = 0
        state = {"truncated": False}

        def add_rows(payload: list[dict[str, Any]]) -> int:
            added = 0
            for row in payload:
                key = _event_key(row)
                if key in seen:
                    continue
                seen.add(key)
                rows.append(row)
                added += 1
            return added

        def check_budget() -> None:
            nonlocal requests_made
            if requests_made >= max_subwindows:
                raise _PaginationBudgetExceeded()

        def fetch_page(q: str, start: datetime, end: datetime, extra: dict[str, Any] | None = None) -> list[dict[str, Any]]:
            nonlocal requests_made
            check_budget()
            requests_made += 1
            vars_: dict[str, Any] = {
                "zone": zone_id, "since": iso_z(start), "until": iso_z(end), "limit": limit,
            }
            if extra:
                vars_.update(extra)
            return self._post_fw_page(q, vars_)

        def one_second(start: datetime, end: datetime, first_payload: list[dict[str, Any]]) -> None:
            """Subventana de 1 s llena: cursor compuesto (datetime, rayName) si la API lo acepta."""
            payload = list(first_payload)
            last = payload[-1] if payload else {}
            last_ray = str(last.get("rayName") or "") if isinstance(last, dict) else ""
            if not allow_cursor:
                state["truncated"] = True
                result.warnings.append(
                    "Cursor compuesto no confirmado por el sondeo; truncamiento explícito en 1 s"
                )
                return
            if not last_ray or any(not str(r.get("rayName") or "") for r in payload):
                state["truncated"] = True
                result.warnings.append(
                    "Ventana de 1 s llena sin rayName para cursor compuesto; truncamiento explícito"
                )
                return
            while len(payload) >= limit:
                try:
                    page = fetch_page(cursor_query, start, end, {"ray": last_ray})
                except _PaginationBudgetExceeded:
                    raise
                except CloudflareApiError as exc:
                    # Cualquier error de API que no sea de autenticación se trata como
                    # cursor no soportado (los de red no son CloudflareApiError y suben).
                    if _cursor_error_is_auth(exc):
                        raise
                    state["truncated"] = True
                    result.warnings.append(
                        "Cursor compuesto no soportado por la API; truncamiento explícito en 1 s"
                    )
                    return
                if not page:
                    break
                prev_keys = {_event_key(r) for r in payload}
                for row in page:
                    _ = add_rows([row])
                new_keys = {_event_key(r) for r in page}
                if new_keys <= prev_keys:
                    state["truncated"] = True
                    result.warnings.append("Cursor compuesto sin avance; truncamiento explícito")
                    return
                payload = page
                last_ray = str(page[-1].get("rayName") or "")

        def visit(start: datetime, end: datetime, depth: int = 0) -> None:
            if start >= end:
                return
            try:
                payload = fetch_page(query, start, end)
            except _PaginationBudgetExceeded:
                state["truncated"] = True
                result.warnings.append(
                    f"Presupuesto de subventanas agotado ({max_subwindows}); truncamiento explícito"
                )
                return
            add_rows(payload)
            if len(payload) < limit:
                return
            width = (end - start)
            if width > timedelta(seconds=1):
                # División por mitades alineada a segundos (la API usa precisión de s).
                half = max(1, int(width.total_seconds() // 2))
                mid = start + timedelta(seconds=half)
                if mid <= start or mid >= end:
                    mid = start + timedelta(seconds=1)
                if mid < end:
                    visit(start, mid, depth + 1)
                    visit(mid, end, depth + 1)
                else:
                    visit(start, end, depth + 1)
                return
            # 1 segundo lleno: cursor compuesto o truncamiento explícito.
            try:
                one_second(start, end, payload)
            except _PaginationBudgetExceeded:
                state["truncated"] = True
                result.warnings.append(
                    f"Presupuesto de subventanas agotado ({max_subwindows}); truncamiento explícito"
                )

        if start_all < end_all:
            visit(start_all, end_all)
        result.rows = rows
        result.truncated = bool(state["truncated"])
        intervals = [max(1, _as_int(r.get("sampleInterval"), 1) or 1) for r in rows]
        result.max_sample_interval = max(intervals, default=1)
        return result

    def fetch_firewall(
        self, zone_id: str, since: datetime, until: datetime, limit: int,
        *, fields: tuple[str, ...] | list[str] | None = None, allow_cursor: bool = False,
    ) -> list[dict[str, Any]]:
        """Compatibilidad: devuelve solo las filas (usa `fetch_firewall_detailed`)."""
        return self.fetch_firewall_detailed(
            zone_id, since, until, limit, fields=fields, allow_cursor=allow_cursor,
        ).rows

    def fetch_http_requests(self, zone_id: str, day_start: datetime, day_end: datetime) -> int:
        """Peticiones HTTP totales de la zona en [day_start, day_end) según httpRequestsAdaptiveGroups."""
        data = self._post_graphql(HTTP_AGG_QUERY, {
            "zone": zone_id,
            "since": iso_z(day_start),
            "until": iso_z(day_end),
        })
        rows = self._zone_rows(data, "httpRequestsAdaptiveGroups")
        if not rows:
            return 0
        return max(0, _as_int(rows[0].get("count")))

    def fetch_http_hourly(
        self,
        zone_id: str,
        since: datetime,
        until: datetime,
        *,
        dims: dict[str, bool] | None = None,
        limit: int = 10000,
        time_field: str = "datetime",
        max_subwindows: int = DEFAULT_PAGINATION_BUDGET,
    ) -> HttpGroupsResult:
        """Agrupa HTTP por hora sin cortar en silencio.

        Si una página llega llena divide la ventana por mitades hasta agotar los
        grupos; en ventanas de 1 s llenas (o si se agota el presupuesto) devuelve
        `truncated=True` con aviso, nunca una lista parcial sin señalizar.
        """
        dims = dims or {}
        usable = [k for k in ("host", "method", "status", "country") if dims.get(k)]
        result = HttpGroupsResult()
        if not usable:
            return result
        time_field = str(time_field or "datetime")
        selection = ["count", time_field] + [HTTP_CANDIDATE_DIMENSIONS[k] for k in usable]
        query = (
            "query($zone: string, $since: Time, $until: Time, $limit: Int) {\n"
            "  viewer { zones(filter: {zoneTag: $zone}) {\n"
            "    httpRequestsAdaptiveGroups(\n"
            "      filter: {datetime_geq: $since, datetime_lt: $until}\n"
            "      limit: $limit\n"
            "    ) {\n        " + "\n        ".join(dict.fromkeys(selection)) + "\n    }\n"
            "  } }\n}\n"
        )
        limit = max(1, int(limit))
        start_all = ensure_utc(since)
        end_all = ensure_utc(until)
        requests_made = 0
        state = {"truncated": False}

        def fetch_page(start: datetime, end: datetime) -> list[dict[str, Any]]:
            nonlocal requests_made
            if requests_made >= max_subwindows:
                raise _PaginationBudgetExceeded()
            requests_made += 1
            data = self._post_graphql(query, {
                "zone": zone_id, "since": iso_z(start), "until": iso_z(end), "limit": limit,
            })
            return self._zone_rows(data, "httpRequestsAdaptiveGroups")

        def visit(start: datetime, end: datetime, depth: int = 0) -> None:
            if start >= end:
                return
            try:
                payload = fetch_page(start, end)
            except _PaginationBudgetExceeded:
                state["truncated"] = True
                result.warnings.append(
                    f"Presupuesto de subventanas HTTP agotado ({max_subwindows}); truncamiento explícito"
                )
                return
            if len(payload) < limit:
                result.rows.extend(payload)
                return
            width = end - start
            if width > timedelta(seconds=1):
                # La página llena no se acumula: los hijos cubren toda la ventana y
                # sus grupos son los únicos que se suman (evita duplicar conteos).
                half = max(1, int(width.total_seconds() // 2))
                mid = start + timedelta(seconds=half)
                if mid <= start or mid >= end:
                    mid = start + timedelta(seconds=1)
                if mid < end:
                    visit(start, mid, depth + 1)
                    visit(mid, end, depth + 1)
                else:
                    result.rows.extend(payload)
                    state["truncated"] = True
                    result.warnings.append(
                        "Ventana HTTP de 1 s llena sin cursor disponible; truncamiento explícito"
                    )
                return
            # 1 s lleno: se conserva la página parcial y se marca truncamiento visible.
            result.rows.extend(payload)
            state["truncated"] = True
            result.warnings.append(
                "Ventana HTTP de 1 s llena sin cursor disponible; truncamiento explícito"
            )

        if start_all < end_all:
            visit(start_all, end_all)
        result.truncated = bool(state["truncated"])
        return result


def _errors_text(body: Any) -> str:
    """Resumen legible de un cuerpo de error de Cloudflare (errors[] o success=false)."""
    if not isinstance(body, dict):
        return ""
    errors = body.get("errors")
    if isinstance(errors, dict):
        errors = [errors]
    if isinstance(errors, list) and errors:
        parts = []
        for err in errors:
            if isinstance(err, dict):
                parts.append(str(err.get("message") or err))
            else:
                parts.append(str(err))
        return "; ".join(parts)
    if body.get("success") is False:
        return "success=false"
    return ""


def check_schema(ch: Any) -> None:
    """Comprueba que las tablas base de ClickHouse existen; si no, error claro."""
    for table in (EVENTS_TABLE, DAILY_STATS_TABLE):
        try:
            ch.query(f"SELECT 1 FROM {table} LIMIT 0")
        except Exception as exc:
            raise RuntimeError(
                f"esquema ClickHouse no inicializado: falta o falla {table} ({exc}). "
                "Ejecuta sql/init_clickhouse.sql"
            ) from exc


def apply_retention(ch: Any, cfg: dict[str, Any]) -> None:
    """Alinea el TTL de TABLA de siem.events con general.retention_raw_days."""
    days = int((cfg.get("general") or {}).get("retention_raw_days", 90))
    if days <= 0:
        raise ValueError("general.retention_raw_days debe ser > 0")
    rows = ch.query("SHOW CREATE TABLE siem.events").result_rows
    if not rows:
        raise RuntimeError("no se pudo leer la definición de siem.events")
    ddl = str(rows[0][0])
    if table_ttl_matches(ddl, days):
        return
    ch.command(f"ALTER TABLE siem.events MODIFY TTL toDateTime(datetime) + INTERVAL {days} DAY")
    logger.info("[poller] TTL de tabla de siem.events actualizado a %d días", days)


def fetch_existing_keys(ch: Any, zone_id: str, since: datetime, until: datetime) -> tuple[set[str], set[str]]:
    """(cf_rays, event_hashes) ya presentes en ClickHouse para la zona/ventana."""
    res = ch.query(
        EXISTING_KEYS_SQL,
        parameters={
            "zone_id": zone_id,
            "since": ch_param(since),
            "until": ch_param(until),
        },
    )
    rays: set[str] = set()
    hashes: set[str] = set()
    for row in res.result_rows or []:
        if not row:
            continue
        if len(row) > 0 and row[0]:
            rays.add(str(row[0]))
        if len(row) > 1 and row[1]:
            hashes.add(str(row[1]))
    return rays, hashes


def fetch_existing_rays(ch: Any, zone_id: str, since: datetime, until: datetime) -> set[str]:
    """Compatibilidad: solo cf_ray existentes."""
    return fetch_existing_keys(ch, zone_id, since, until)[0]


def _record_poll_run(
    session: Any,
    *,
    zone_id: str,
    domain: str,
    kind: str,
    started_at: datetime,
    finished_at: datetime | None,
    window_from: datetime | None,
    window_to: datetime | None,
    downloaded: int = 0,
    inserted: int = 0,
    skipped: int = 0,
    truncated: bool = False,
    max_sample_interval: int = 1,
    lag_minutes: int = 0,
    gap_detected: bool = False,
    gap_from: datetime | None = None,
    gap_to: datetime | None = None,
    error: str | None = None,
    details: dict[str, Any] | None = None,
) -> PollRun:
    run = PollRun(
        zone_id=str(zone_id), domain=str(domain), kind=str(kind),
        started_at=started_at, finished_at=finished_at,
        window_from=window_from, window_to=window_to,
        events_downloaded=int(downloaded), events_inserted=int(inserted),
        events_skipped=int(skipped), truncated=bool(truncated),
        max_sample_interval=max(1, int(max_sample_interval or 1)),
        lag_minutes=max(0, int(lag_minutes)), gap_detected=bool(gap_detected),
        gap_from=gap_from, gap_to=gap_to,
        error=(str(error)[:1000] if error else None),
        details_json=json.dumps(details or {}, ensure_ascii=False, default=str)[:4000],
    )
    session.add(run)
    session.commit()
    session.refresh(run)
    return run


def prune_poll_runs(session: Any, now: datetime, days: int = 90) -> int:
    """Elimina filas de poll_run con más de `days` días (retención 90)."""
    cutoff = ensure_utc(now) - timedelta(days=int(days))
    rows = session.exec(select(PollRun).where(PollRun.started_at < cutoff)).all()
    for row in rows:
        session.delete(row)
    if rows:
        session.commit()
    return len(rows)


def _fields_for_zone(
    matrix: dict[str, Any], zone_id: str, domain: str
) -> tuple[tuple[str, ...], bool]:
    return zone_fields(matrix, zone_id, domain)


def poll_zones(
    cfg: dict[str, Any],
    *,
    api: Any,
    ch: Any,
    session: Any,
    now: datetime,
    log: logging.Logger = logger,
    matrix: dict[str, Any] | None = None,
    matrix_warnings: list[str] | None = None,
    backfill_hours: int | None = None,
) -> dict[str, Any]:
    """Sincroniza zonas y trae los eventos nuevos de cada una. Aislado por zona."""
    now = ensure_utc(now).replace(microsecond=0)
    cf = cfg.get("cloudflare") or {}
    limit = int(cf.get("fetch_limit", 1000))
    overlap = timedelta(minutes=float(cf.get("overlap_minutes", 10)))
    lookback = timedelta(hours=float(cf.get("lookback_hours", 24)))
    retention_hours = float(cf.get("dataset_retention_hours", DEFAULT_RETENTION_HOURS))
    earliest_recoverable = now - timedelta(hours=retention_hours)
    if matrix is None:
        matrix, matrix_warnings = load_availability()
    matrix_warnings = list(matrix_warnings or [])
    kind = "backfill" if backfill_hours else "poll"

    summary: dict[str, Any] = {
        "zones_ok": 0,
        "zones_failed": 0,
        "zones_truncated": 0,
        "zones_inactive": 0,
        "events_fetched": 0,
        "events_inserted": 0,
        "events_skipped": 0,
        "zones": [],  # [{"zone_id", "domain", "tenant_id"}] para refresh_daily_stats
        "warnings": list(matrix_warnings),
        "gaps": [],
        "truncated_zones": [],
    }

    token_zones = api.list_zones()
    token_ids = {str(z.get("id")) for z in token_zones}
    # Zonas desaparecidas del token -> inactive=false, sin borrar datos.
    active_zones = session.exec(select(Zone).where(Zone.active == True)).all()  # noqa: E712
    for z in active_zones:
        if z.cf_zone_id in token_ids:
            continue
        z.active = False
        session.add(z)
        _record_poll_run(
            session, zone_id=z.cf_zone_id, domain=z.domain, kind="lifecycle",
            started_at=now, finished_at=now, window_from=None, window_to=None,
            error="Zona desaparecida del token; marcada inactiva",
            details={"event": "zone_deactivated"},
        )
        summary["zones_inactive"] += 1
        log.warning("[poller] zona %s (%s) ausente del token: marcada inactiva", z.domain, z.cf_zone_id)
    session.commit()

    for cf_zone in token_zones:
        zone_id = str(cf_zone["id"])
        domain = str(cf_zone["name"])
        started = ensure_utc(now)
        old_zone = session.get(Zone, zone_id)
        old_tenant = int(old_zone.tenant_id) if old_zone is not None else None
        details: dict[str, Any] = {}
        try:
            tenant_id = upsert_zone(session, zone_id, domain, cfg)
            session.commit()
            if old_tenant is not None and old_tenant != int(tenant_id):
                details["tenant_change"] = {"from": old_tenant, "to": int(tenant_id), "at": iso_z(now)}
                log.info("[poller] %s: cambio de tenant %s -> %s (solo eventos nuevos)",
                         domain, old_tenant, tenant_id)

            state = session.get(PollState, zone_id)
            gap_detected = False
            gap_from = gap_to = None
            if backfill_hours:
                # Reingesta: solo inserta ausentes, sin tocar checkpoint.
                since = max(earliest_recoverable, now - timedelta(hours=int(backfill_hours)))
                if since <= earliest_recoverable and now - timedelta(hours=int(backfill_hours)) < earliest_recoverable:
                    gap_detected = True
                    gap_from = now - timedelta(hours=int(backfill_hours))
                    gap_to = earliest_recoverable
            elif state is not None:
                since = ensure_utc(state.last_ts) - overlap
                if since < earliest_recoverable:
                    gap_detected = True
                    gap_from = ensure_utc(state.last_ts)
                    gap_to = earliest_recoverable
                    since = earliest_recoverable
            else:
                since = now - lookback

            fields, has_matrix = _fields_for_zone(matrix, zone_id, domain)
            if not has_matrix:
                details["fields_mode"] = "minimum"
                details.setdefault("warnings", []).append("Zona sin matriz de campos; lista mínima")
            if matrix_warnings:
                details["matrix_warnings"] = matrix_warnings[:5]

            allow_cursor = cursor_supported(matrix, zone_id, domain)
            details["cursor_rayName_gt"] = bool(allow_cursor)
            fetch = getattr(api, "fetch_firewall_detailed", None)
            if callable(fetch):
                try:
                    result = fetch(
                        zone_id, since, now, limit, fields=fields, allow_cursor=allow_cursor,
                    )
                except TypeError:
                    try:
                        result = fetch(zone_id, since, now, limit, fields=fields)
                    except TypeError:
                        result = fetch(zone_id, since, now, limit)
            else:
                rows = api.fetch_firewall(zone_id, since, now, limit)
                result = FetchResult(rows=list(rows or []))
            if not isinstance(result, FetchResult):
                if isinstance(result, dict):
                    result = FetchResult(**result)
                else:
                    result = FetchResult(rows=list(result or []))
            warnings = list(result.warnings or [])
            if result.truncated:
                if not warnings:
                    warnings.append("Descarga truncada explícitamente; checkpoint sin avanzar")
                summary["zones_truncated"] += 1
                summary["truncated_zones"].append(domain)

            existing_rays, existing_hashes = fetch_existing_keys(ch, zone_id, since, now)
            batch_rays: set[str] = set()
            batch_hashes: set[str] = set()
            to_insert: list[tuple] = []
            skipped = 0
            country_warnings: list[str] = []
            for ev in result.rows:
                row = normalize(ev, tenant_id, zone_id, country_warnings)
                idx = {name: i for i, name in enumerate(EVENTS_COLUMNS)}
                ray = str(row[idx["cf_ray"]] or "")
                ev_hash = str(row[idx["event_hash"]] or "")
                if ray:
                    duplicate = ray in existing_rays or ray in batch_rays
                else:
                    duplicate = ev_hash in existing_hashes or ev_hash in batch_hashes
                if duplicate:
                    skipped += 1
                    continue
                if ray:
                    batch_rays.add(ray)
                else:
                    batch_hashes.add(ev_hash)
                to_insert.append(row)

            if to_insert:
                ch.insert(EVENTS_TABLE, to_insert, column_names=EVENTS_COLUMNS)

            # Un hueco registrado no impide avanzar: ya se recuperó desde el punto
            # más antiguo disponible. Lo que bloquea el checkpoint es un truncamiento.
            complete = not result.truncated
            if complete and not backfill_hours:
                session.merge(PollState(zone_id=zone_id, last_ts=now))
                session.commit()
            elif complete and backfill_hours and state is None:
                # Backfill en una zona sin checkpoint: se fija el checkpoint actual
                # (nunca hacia atrás; los datos vieja ventana quedan insertados).
                session.merge(PollState(zone_id=zone_id, last_ts=now))
                session.commit()
            elif not complete:
                session.commit()

            lag = 0 if complete else max(0, int((now - (ensure_utc(state.last_ts) if state else since)).total_seconds() // 60))
            if gap_detected:
                summary["gaps"].append({"zone_id": zone_id, "domain": domain, "from": iso_z(gap_from), "to": iso_z(gap_to)})
            details["warnings"] = list(details.get("warnings") or []) + warnings[:10] + country_warnings[:10]
            safe_error = None
            if result.truncated:
                safe_error = warnings[-1] if warnings else "Descarga truncada"
            if gap_detected:
                gap_msg = f"Hueco detectado: {iso_z(gap_from)} -> {iso_z(gap_to)}"
                details.setdefault("warnings", []).append(gap_msg)
            _record_poll_run(
                session, zone_id=zone_id, domain=domain, kind=kind,
                started_at=started, finished_at=ensure_utc(now),
                window_from=since, window_to=now,
                downloaded=len(result.rows), inserted=len(to_insert), skipped=skipped,
                truncated=result.truncated, max_sample_interval=result.max_sample_interval,
                lag_minutes=lag, gap_detected=gap_detected, gap_from=gap_from, gap_to=gap_to,
                error=safe_error, details=details,
            )

            summary["events_fetched"] += len(result.rows)
            summary["events_inserted"] += len(to_insert)
            summary["events_skipped"] += skipped
            if result.truncated:
                summary["zones_failed"] += 1
                log.warning("[poller] %s: descarga truncada (%s); checkpoint NO avanza", domain, safe_error)
                continue
            summary["zones_ok"] += 1
            summary["zones"].append({
                "zone_id": zone_id,
                "domain": domain,
                "tenant_id": int(tenant_id),
            })
            log.info(
                "[poller] %s: %d eventos nuevos, %d duplicados omitidos%s",
                domain, len(to_insert), skipped,
                f", hueco {iso_z(gap_from)}->{iso_z(gap_to)}" if gap_detected else "",
            )
        except Exception as exc:  # una zona rota no debe parar al resto
            session.rollback()
            summary["zones_failed"] += 1
            log.error("[poller] %s: error en la zona, se continúa con el resto: %s", domain, exc)
            log.debug("[poller] %s: detalle", domain, exc_info=True)
            try:
                _record_poll_run(
                    session, zone_id=zone_id, domain=domain, kind=kind,
                    started_at=started, finished_at=ensure_utc(now), window_from=None, window_to=now,
                    error=f"{type(exc).__name__}: {exc}"[:500], details=details,
                )
            except Exception:  # noqa: BLE001 - la salud nunca tumba el resto
                session.rollback()
    return summary


def refresh_daily_stats(
    cfg: dict[str, Any],
    *,
    api: Any,
    ch: Any,
    zones: list[dict[str, Any]],
    now: datetime,
    log: logging.Logger = logger,
) -> int:
    """Recalcula siem.daily_stats para los últimos `daily_stats_refresh_days` días UTC."""
    cf = cfg.get("cloudflare") or {}
    days = max(1, int(cf.get("daily_stats_refresh_days", 2)))
    now = ensure_utc(now)
    today = now.date()
    day_list: list[date] = [today - timedelta(days=i) for i in range(days)]
    window_start = datetime.combine(min(day_list), dtime.min, tzinfo=timezone.utc)
    window_end = datetime.combine(today + timedelta(days=1), dtime.min, tzinfo=timezone.utc)

    rows = ch.query(
        EVENT_DAILY_SQL,
        parameters={"since": ch_param(window_start), "until": ch_param(window_end)},
    ).result_rows
    ev_stats: dict[tuple[date, str], dict[str, int]] = {}
    for row in rows:
        day, _tenant_id, zone_id, threats, blocked, unique_ips, challenged = row
        ev_stats[(day, str(zone_id))] = {
            "threats": int(threats),
            "blocked": int(blocked),
            "unique_ips": int(unique_ips),
            "challenged": int(challenged),
        }

    updated_at = now.replace(microsecond=0)
    out: list[tuple] = []
    for z in zones:
        zone_id = str(z["zone_id"])
        domain = str(z["domain"])
        tenant_id = int(z["tenant_id"])
        for day in day_list:
            day_start = datetime.combine(day, dtime.min, tzinfo=timezone.utc)
            day_end = day_start + timedelta(days=1)
            try:
                requests = api.fetch_http_requests(zone_id, day_start, day_end)
            except Exception as exc:
                log.warning(
                    "[poller] %s: no se pudo obtener httpRequestsAdaptiveGroups de %s (%s); "
                    "no se actualiza esa fila de daily_stats",
                    domain, day.isoformat(), exc,
                )
                continue
            st = ev_stats.get((day, zone_id), {})
            out.append((
                day,
                tenant_id,
                zone_id,
                int(requests),
                st.get("blocked", 0),
                st.get("unique_ips", 0),
                st.get("threats", 0),
                st.get("challenged", 0),
                updated_at,
            ))

    if out:
        ch.insert(DAILY_STATS_TABLE, out, column_names=DAILY_STATS_COLUMNS)
    log.info("[poller] daily_stats: %d filas actualizadas", len(out))
    return len(out)


def _record_http_agg_run(
    session: Any,
    *,
    zone_id: str,
    domain: str,
    now: datetime,
    downloaded: int,
    inserted: int,
    truncated: bool,
    errors: list[str],
    details: dict[str, Any],
) -> None:
    """Registra la salud del refresco HTTP por zona (sin tumbar la pasada)."""
    if session is None:
        return
    try:
        _record_poll_run(
            session, zone_id=zone_id, domain=domain, kind="http_agg",
            started_at=now, finished_at=now,
            window_from=details.get("window_from"), window_to=details.get("window_to"),
            downloaded=downloaded, inserted=inserted, skipped=0,
            truncated=truncated, max_sample_interval=1, lag_minutes=0,
            error="; ".join(errors)[:1000] if errors else None,
            details=details,
        )
    except Exception:  # noqa: BLE001 - la salud nunca tumba la pasada
        try:
            session.rollback()
        except Exception:
            pass


def refresh_http_agg(
    cfg: dict[str, Any],
    *,
    api: Any,
    ch: Any,
    zones: list[dict[str, Any]],
    now: datetime,
    matrix: dict[str, Any],
    log: logging.Logger = logger,
    session: Any | None = None,
    time_field_by_zone: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Agregados HTTP horarios; devuelve filas y si falló/truncó cualquier día.

    Los errores/truncamientos por día o zona se registran como `poll_run`
    (`kind="http_agg"`) para que sean visibles en salud y Admin → Ingesta.
    """
    cf = cfg.get("cloudflare") or {}
    days = max(1, int(cf.get("daily_stats_refresh_days", 2)))
    now = ensure_utc(now)
    today = now.date()
    day_list = [today - timedelta(days=i) for i in range(days)]
    updated_at = now.replace(microsecond=0)
    total_rows = 0
    failed = False
    time_field_by_zone = time_field_by_zone or {}
    for z in zones:
        zone_id = str(z["zone_id"])
        tenant_id = int(z["tenant_id"])
        domain = str(z.get("domain") or "")
        dims = http_dimensions(matrix, zone_id, domain)
        if not any(dims.values()):
            continue
        if time_field_by_zone is None:
            time_field = "datetime"
        else:
            time_field = str(time_field_by_zone.get(zone_id) or "")
        zone_errors: list[str] = []
        zone_truncated = False
        zone_downloaded = 0
        zone_inserted = 0
        window_from = datetime.combine(min(day_list), dtime.min, tzinfo=timezone.utc)
        window_to = now
        if not time_field:
            failed = True
            zone_errors.append("Sin dimensión temporal HTTP confirmada por el sondeo")
            log.warning("[poller] %s: http_agg_hourly omitido: sin dimensión temporal confirmada", domain)
            _record_http_agg_run(
                session, zone_id=zone_id, domain=domain, now=now,
                downloaded=0, inserted=0, truncated=False, errors=zone_errors,
                details={"time_field": "", "window_from": window_from, "window_to": window_to},
            )
            continue
        try:
            if not ensure_http_agg_schema(ch, dims):
                continue
        except Exception as exc:  # noqa: BLE001
            failed = True
            msg = f"no se pudo crear siem.http_agg_hourly: {type(exc).__name__}: {exc}"
            zone_errors.append(msg)
            log.error("[poller] %s: %s", domain, msg)
            _record_http_agg_run(
                session, zone_id=zone_id, domain=domain, now=now,
                downloaded=0, inserted=0, truncated=False, errors=zone_errors,
                details={"time_field": time_field, "window_from": window_from, "window_to": window_to},
            )
            continue
        fetch_hourly = getattr(api, "fetch_http_hourly", None)
        if not callable(fetch_hourly):
            failed = True
            zone_errors.append("el cliente de API no implementa fetch_http_hourly")
            _record_http_agg_run(
                session, zone_id=zone_id, domain=domain, now=now,
                downloaded=0, inserted=0, truncated=False, errors=zone_errors,
                details={"time_field": time_field, "window_from": window_from, "window_to": window_to},
            )
            continue
        buckets: dict[tuple, int] = {}
        for day in day_list:
            day_start = datetime.combine(day, dtime.min, tzinfo=timezone.utc)
            day_end = datetime.combine(day + timedelta(days=1), dtime.min, tzinfo=timezone.utc)
            if day_end > now:
                day_end = now
            if day_end <= day_start:
                continue
            try:
                result = fetch_hourly(zone_id, day_start, day_end, dims=dims, time_field=time_field)
            except TypeError:
                # Compatibilidad con clientes/fakes antiguos sin time_field.
                result = fetch_hourly(zone_id, day_start, day_end, dims=dims)
            except Exception as exc:  # noqa: BLE001
                failed = True
                msg = f"{day.isoformat()}: {type(exc).__name__}: {exc}"
                zone_errors.append(msg[:400])
                log.warning("[poller] %s: http_agg_hourly falló para %s: %s", domain, day, exc)
                continue
            if isinstance(result, dict):
                result = HttpGroupsResult(**result)
            elif not isinstance(result, HttpGroupsResult):
                result = HttpGroupsResult(rows=list(result or []))
            if result.truncated:
                failed = True
                zone_truncated = True
                text = "; ".join(str(w) for w in (result.warnings or [])) or "grupos HTTP truncados"
                zone_errors.append(f"{day.isoformat()}: {text}"[:400])
                log.warning("[poller] %s: http_agg_hourly truncado para %s: %s", domain, day, text)
            rows = list(result.rows or [])
            zone_downloaded += len(rows)
            for row in rows:
                if not isinstance(row, dict):
                    continue
                raw_dt = (
                    row.get(time_field) or row.get("datetime") or row.get("datetimeHour")
                    or day_start
                )
                try:
                    hour_dt = _parse_dt(str(raw_dt)) if not isinstance(raw_dt, datetime) else ensure_utc(raw_dt)
                except Exception:  # noqa: BLE001
                    continue
                hour_dt = hour_dt.replace(minute=0, second=0, microsecond=0)
                host = str(row.get(HTTP_CANDIDATE_DIMENSIONS["host"]) or "").lower()[:255] if dims.get("host") else ""
                method = str(row.get(HTTP_CANDIDATE_DIMENSIONS["method"]) or "").upper()[:16] if dims.get("method") else ""
                status = _clamp_u16(row.get(HTTP_CANDIDATE_DIMENSIONS["status"])) if dims.get("status") else 0
                country = derive.normalize_country(row.get(HTTP_CANDIDATE_DIMENSIONS["country"]))[0] if dims.get("country") else ""
                count = max(0, _as_int(row.get("count")))
                key = (hour_dt, tenant_id, zone_id, host, method, status, country)
                buckets[key] = buckets.get(key, 0) + count
        out = [
            (hour, tid, zid, host, method, status, country, count, updated_at)
            for (hour, tid, zid, host, method, status, country), count in buckets.items()
        ]
        try:
            if out:
                ch.insert(HTTP_AGG_TABLE, out, column_names=HTTP_AGG_COLUMNS)
                zone_inserted = len(out)
                total_rows += len(out)
        except Exception as exc:  # noqa: BLE001
            failed = True
            msg = f"{type(exc).__name__}: {exc}"
            zone_errors.append(msg[:400])
            log.error("[poller] %s: insert de http_agg_hourly falló: %s", domain, exc)
        _record_http_agg_run(
            session, zone_id=zone_id, domain=domain, now=now,
            downloaded=zone_downloaded, inserted=zone_inserted,
            truncated=zone_truncated, errors=zone_errors,
            details={
                "time_field": time_field,
                "window_from": window_from,
                "window_to": window_to,
                "errors": zone_errors[:10],
            },
        )
    return {"rows": total_rows, "failed": failed}


def run_pass(
    cfg: dict[str, Any],
    *,
    api: Any,
    ch: Any,
    session: Any,
    now: datetime | None = None,
    log: logging.Logger = logger,
    matrix: dict[str, Any] | None = None,
    matrix_warnings: list[str] | None = None,
    backfill_hours: int | None = None,
) -> dict[str, Any]:
    """Pasada completa: eventos de todas las zonas + refresco de agregados."""
    now = ensure_utc(now) if now is not None else utcnow()
    now = now.replace(microsecond=0)
    if matrix is None:
        matrix, matrix_warnings = load_availability()
    summary = poll_zones(
        cfg, api=api, ch=ch, session=session, now=now, log=log,
        matrix=matrix, matrix_warnings=matrix_warnings, backfill_hours=backfill_hours,
    )
    try:
        summary["stats_rows"] = refresh_daily_stats(
            cfg, api=api, ch=ch, zones=summary["zones"], now=now, log=log,
        )
        summary["stats_failed"] = False
    except Exception as exc:
        log.error("[poller] error al refrescar daily_stats: %s", exc)
        summary["stats_rows"] = 0
        summary["stats_failed"] = True
    try:
        time_fields = {
            z["zone_id"]: http_time_field(matrix, z["zone_id"], str(z.get("domain") or ""))
            for z in summary["zones"]
        }
        agg = refresh_http_agg(
            cfg, api=api, ch=ch, zones=summary["zones"], now=now, matrix=matrix, log=log,
            session=session, time_field_by_zone=time_fields,
        )
        summary["http_agg_rows"] = int(agg.get("rows", 0))
        summary["http_agg_failed"] = bool(agg.get("failed"))
    except Exception as exc:
        log.error("[poller] error al refrescar http_agg_hourly: %s", exc)
        summary["http_agg_rows"] = 0
        summary["http_agg_failed"] = True
    try:
        summary["poll_runs_pruned"] = prune_poll_runs(session, now)
    except Exception:  # noqa: BLE001 - la poda no rompe la pasada
        session.rollback()
        summary["poll_runs_pruned"] = 0
    return summary


def _dry_run(cfg: dict[str, Any], token: str, now: datetime, log: logging.Logger) -> int:
    """Prueba de la API sin escribir en SQLite ni ClickHouse (solo lectura)."""
    cf = cfg.get("cloudflare") or {}
    limit = int(cf.get("fetch_limit", 1000))
    since = now - timedelta(hours=float(cf.get("lookback_hours", 24)))
    matrix, _warnings = load_availability()
    try:
        with CloudflareApi(token) as api:
            zones = api.list_zones()
            total = 0
            for z in zones:
                fields, _ = _fields_for_zone(matrix, str(z["id"]), str(z.get("name") or ""))
                result = api.fetch_firewall_detailed(
                    str(z["id"]), since, now, limit, fields=fields,
                    allow_cursor=cursor_supported(matrix, str(z["id"]), str(z.get("name") or "")),
                )
                total += len(result.rows)
                print(f"[dry-run] {z['name']}: {len(result.rows)} eventos"
                      + (" (truncado)" if result.truncated else ""))
                for ev in result.rows[:1]:
                    normalize(ev, 0, str(z["id"]))
            print(f"[dry-run] total: {total} eventos; no se ha escrito nada")
    except Exception as exc:
        log.error("dry-run falló: %s", exc)
        return 1
    return 0


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python -m ingest.cf_poller", description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--dry-run", action="store_true",
        help="consulta la API de Cloudflare e imprime conteos sin escribir en las BD",
    )
    group.add_argument(
        "--probe-fields", action="store_true",
        help="fase 0: sondea disponibilidad de campos por zona y genera config/field_availability.yaml (solo lectura)",
    )
    parser.add_argument("--zone", default="", help="con --probe-fields: limita el sondeo a un dominio o zone id")
    parser.add_argument(
        "--backfill-hours", type=int, default=0,
        help="reingesta opcional de las últimas N horas: solo inserta ausentes, sin mover checkpoints",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    log = logging.getLogger("siem.poller")

    if args.backfill_hours and args.backfill_hours < 0:
        log.error("--backfill-hours debe ser positivo")
        return 2
    if args.probe_fields and args.backfill_hours:
        log.error("--probe-fields no se combina con --backfill-hours")
        return 2

    try:
        cfg = load_config()
        from app import settings as app_settings

        cfg = app_settings.apply_overrides(cfg)
    except Exception as exc:
        log.error("no se pudo cargar la configuración: %s", exc)
        return 2

    token = (os.environ.get("CF_API_TOKEN") or "").strip()
    if not token or token == "change_me":
        log.error("CF_API_TOKEN no está definido (revisa .env)")
        return 2

    now = utcnow().replace(microsecond=0)
    if args.probe_fields:
        try:
            with CloudflareApi(token) as api:
                matrix = probe_all(api, now=now, zone_filter=args.zone or None)
            path = write_availability(matrix)
            for line in summary_lines(matrix):
                print(line)
            print(f"[probe] matriz escrita en {path}")
            return 0
        except Exception as exc:
            log.error("sondeo de campos falló: %s", exc)
            return 1
    if args.dry_run:
        return _dry_run(cfg, token, now, log)

    try:
        ensure_schema()
        session = get_sqlite_session()
    except Exception as exc:
        log.error("no se pudo abrir SQLite: %s", exc)
        return 2
    try:
        ch = get_clickhouse_client()
    except Exception as exc:
        log.error("no se pudo conectar a ClickHouse: %s", exc)
        session.close()
        return 2

    rc = 0
    try:
        try:
            check_schema(ch)
            ensure_clickhouse_schema(ch)
        except Exception as exc:
            log.error("%s", exc)
            return 3
        try:
            apply_retention(ch, cfg)
        except Exception as exc:
            log.warning("no se pudo aplicar la retención configurada: %s", exc)
        matrix, matrix_warnings = load_availability()
        for w in matrix_warnings:
            log.warning("[poller] %s", w)
        try:
            with CloudflareApi(token) as api:
                summary = run_pass(
                    cfg, api=api, ch=ch, session=session, now=now, log=log,
                    matrix=matrix, matrix_warnings=matrix_warnings,
                    backfill_hours=(args.backfill_hours or None),
                )
        except Exception as exc:
            log.error("[poller] fallo global de la pasada: %s", exc)
            return 1
        log.info(
            "[poller] resumen: zonas ok=%d fallidas=%d truncadas=%d inactivas=%d, "
            "eventos nuevos=%d, duplicados=%d, daily_stats=%d, http_agg=%d",
            summary["zones_ok"], summary["zones_failed"], summary.get("zones_truncated", 0),
            summary.get("zones_inactive", 0), summary["events_inserted"],
            summary["events_skipped"], summary["stats_rows"], summary.get("http_agg_rows", 0),
        )
        if summary["zones_failed"] or summary.get("stats_failed") or summary.get("http_agg_failed"):
            rc = 1
    finally:
        try:
            ch.close()
        except Exception:
            pass
        session.close()
    return rc


if __name__ == "__main__":
    sys.exit(main())
