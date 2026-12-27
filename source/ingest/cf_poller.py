"""Poller de Cloudflare Analytics (GraphQL) -> ClickHouse. Una pasada por invocación.

Uso: `python -m ingest.cf_poller` (o `--dry-run` para probar la API sin escribir).

Qué hace en cada pasada:
  1. Lista todas las zonas del token (paginado) y las sincroniza con SQLite
     (tenant por defecto o `tenancy.zone_tenant_map`).
  2. Por zona, trae los eventos de `firewallEventsAdaptive` desde su checkpoint
     (con un solape configurable hacia atrás para no perder eventos con retraso).
  3. Descarta los ya ingeridos (por `cf_ray`) y los inserta normalizados en
     `siem.events`.
  4. Avanza el checkpoint (`PollState.last_ts`) de esa zona.
  5. Recalcula `siem.daily_stats` para ayer y hoy: `requests` de
     `httpRequestsAdaptiveGroups` y el resto de métricas desde `siem.events`.

Resiliencia: reintentos con backoff para errores de red / 429 / 5xx, y errores
aislados por zona (una zona que falla no impide pollizar las demás).
"""
from __future__ import annotations

import argparse
import logging
import os
import random
import sys
import time
from datetime import date, datetime, time as dtime, timedelta, timezone
from typing import Any, Callable

import httpx

from app.db import get_clickhouse_client, get_sqlite_session, init_db, upsert_zone
from app.models import PollState
from app.timeutils import ch_param, ensure_utc, iso_z, utcnow
from config_loader import load_config

logger = logging.getLogger("siem.poller")

ZONES_URL = "https://api.cloudflare.com/client/v4/zones"
GRAPHQL_URL = "https://api.cloudflare.com/client/v4/graphql"
RETRY_STATUS = frozenset({429, 500, 502, 503, 504})

EVENTS_TABLE = "siem.events"
EVENTS_COLUMNS = [
    "tenant_id", "zone_id", "datetime", "event_type", "client_ip", "asn",
    "asn_name", "country", "method", "path", "user_agent", "status",
    "action", "rule_id", "cf_ray",
]
DAILY_STATS_TABLE = "siem.daily_stats"
DAILY_STATS_COLUMNS = [
    "day", "tenant_id", "zone_id", "requests", "blocked", "unique_ips",
    "threats", "updated_at",
]

# Campos de firewallEventsAdaptive verificados contra la API real (plan Free, 2026-12-27).
# Ojo: clientIP está deprecado (el canónico es clientIp), userAgent no se llama
# clientRequestUserAgent, y el dataset no expone método HTTP ni status.
FW_QUERY = """
query($zone: string, $since: Time, $until: Time, $limit: Int) {
  viewer {
    zones(filter: {zoneTag: $zone}) {
      firewallEventsAdaptive(
        filter: {datetime_geq: $since, datetime_lt: $until}
        limit: $limit
        orderBy: [datetime_ASC]
      ) {
        datetime
        action
        source
        ruleId
        clientIp
        clientAsn
        clientASNDescription
        clientCountryName
        clientRequestPath
        userAgent
        rayName
      }
    }
  }
}
"""

# httpRequests1mGroups NO está disponible en plan Free (error authz);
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

EXISTING_RAYS_SQL = """
SELECT cf_ray FROM siem.events
WHERE zone_id = {zone_id:String}
  AND datetime >= {since:DateTime64(3,'UTC')}
  AND datetime < {until:DateTime64(3,'UTC')}
  AND cf_ray != ''
"""

# Métricas diarias derivadas de los eventos de firewall ya ingeridos.
#   threats    = total de eventos de firewall del día
#   blocked    = eventos con action en ('block', 'connection_close')
#   unique_ips = IPs únicas (IPv4 + IPv6) vistas en eventos de firewall
EVENT_DAILY_SQL = """
SELECT toDate(datetime) AS day,
       any(tenant_id) AS tenant_id,
       zone_id,
       count() AS threats,
       countIf(action IN ('block', 'connection_close')) AS blocked,
       uniqExact(client_ip) AS unique_ips
FROM siem.events
WHERE datetime >= {since:DateTime64(3,'UTC')}
  AND datetime < {until:DateTime64(3,'UTC')}
GROUP BY day, zone_id
"""


class CloudflareApiError(RuntimeError):
    """Error devuelto por la API de Cloudflare (HTTP, success=false o errors de GraphQL)."""


def _parse_dt(value: str) -> datetime:
    """Parsea un datetime ISO-8601 de Cloudflare (p. ej. 2026-12-25T00:07:26Z) a UTC aware."""
    return ensure_utc(datetime.fromisoformat(value.replace("Z", "+00:00")))


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def normalize(ev: dict[str, Any], tenant_id: int, zone_id: str) -> tuple:
    """Normaliza un evento de firewallEventsAdaptive a la fila de `siem.events`.

    El orden de la tupla coincide con EVENTS_COLUMNS. Tipos:
    event_type = 1 (firewall); method/status/cf_ray vacíos porque el dataset
    de firewall no los expone (cf_ray se rellena con rayName, verificado).
    """
    raw_dt = ev.get("datetime") or ""
    dt = _parse_dt(raw_dt) if raw_dt else datetime(1970, 1, 1, tzinfo=timezone.utc)
    country = str(ev.get("clientCountryName") or "").strip().upper()[:2]
    if len(country) != 2:
        country = "XX"
    asn = max(0, _as_int(ev.get("clientAsn")))
    return (
        int(tenant_id),
        str(zone_id),
        dt,
        1,  # event_type: firewall
        str(ev.get("clientIp") or "").strip(),
        asn,
        str(ev.get("clientASNDescription") or ""),
        country,
        "",  # method: no disponible en firewallEventsAdaptive
        str(ev.get("clientRequestPath") or ""),
        str(ev.get("userAgent") or ""),
        0,  # status: no disponible en firewallEventsAdaptive
        str(ev.get("action") or ""),
        str(ev.get("ruleId") or ""),
        str(ev.get("rayName") or ""),
    )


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

    def fetch_firewall(
        self, zone_id: str, since: datetime, until: datetime, limit: int
    ) -> list[dict[str, Any]]:
        """Todos los eventos de firewall de la zona en [since, until), paginando."""
        rows: list[dict[str, Any]] = []
        seen: set[Any] = set()
        cursor = ensure_utc(since)
        until = ensure_utc(until)
        limit = max(1, int(limit))
        while cursor < until:
            data = self._post_graphql(FW_QUERY, {
                "zone": zone_id,
                "since": iso_z(cursor),
                "until": iso_z(until),
                "limit": limit,
            })
            payload = self._zone_rows(data, "firewallEventsAdaptive")
            if not payload:
                break
            for row in payload:
                key = row.get("rayName") or (
                    row.get("datetime"), row.get("clientIp"), row.get("clientRequestPath"),
                    row.get("action"), row.get("ruleId"),
                )
                if key in seen:
                    continue
                seen.add(key)
                rows.append(row)
            if len(payload) < limit:
                break
            last_raw = payload[-1].get("datetime")
            last_dt = _parse_dt(last_raw) if last_raw else None
            if last_dt is None or last_dt <= cursor:
                self.log.warning(
                    "[cf] zona %s: página llena sin avance temporal desde %s; se corta para evitar bucle",
                    zone_id, iso_z(cursor),
                )
                break
            cursor = last_dt
        return rows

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
    """Comprueba que las tablas de ClickHouse existen; si no, error claro."""
    for table in (EVENTS_TABLE, DAILY_STATS_TABLE):
        try:
            ch.query(f"SELECT 1 FROM {table} LIMIT 0")
        except Exception as exc:
            raise RuntimeError(
                f"esquema ClickHouse no inicializado: falta o falla {table} ({exc}). "
                "Ejecuta sql/init_clickhouse.sql"
            ) from exc


def apply_retention(ch: Any, cfg: dict[str, Any]) -> None:
    """Alinea el TTL de siem.events con general.retention_raw_days de config.yaml."""
    days = int((cfg.get("general") or {}).get("retention_raw_days", 90))
    if days <= 0:
        raise ValueError("general.retention_raw_days debe ser > 0")
    rows = ch.query("SHOW CREATE TABLE siem.events").result_rows
    if not rows:
        raise RuntimeError("no se pudo leer la definición de siem.events")
    ddl = str(rows[0][0])
    if f"INTERVAL {days} DAY" in ddl or f"toIntervalDay({days})" in ddl:
        return
    ch.command(f"ALTER TABLE siem.events MODIFY TTL toDateTime(datetime) + INTERVAL {days} DAY")
    logger.info("[poller] TTL de siem.events actualizado a %d días", days)


def fetch_existing_rays(ch: Any, zone_id: str, since: datetime, until: datetime) -> set[str]:
    """cf_ray ya presentes en ClickHouse para la zona en la ventana [since, until)."""
    res = ch.query(
        EXISTING_RAYS_SQL,
        parameters={
            "zone_id": zone_id,
            "since": ch_param(since),
            "until": ch_param(until),
        },
    )
    return {str(row[0]) for row in res.result_rows if row and row[0]}


def poll_zones(
    cfg: dict[str, Any],
    *,
    api: Any,
    ch: Any,
    session: Any,
    now: datetime,
    log: logging.Logger = logger,
) -> dict[str, Any]:
    """Sincroniza zonas y trae los eventos nuevos de cada una. Aislado por zona."""
    now = ensure_utc(now).replace(microsecond=0)
    cf = cfg.get("cloudflare") or {}
    limit = int(cf.get("fetch_limit", 1000))
    overlap = timedelta(minutes=float(cf.get("overlap_minutes", 10)))
    lookback = timedelta(hours=float(cf.get("lookback_hours", 24)))

    summary: dict[str, Any] = {
        "zones_ok": 0,
        "zones_failed": 0,
        "events_fetched": 0,
        "events_inserted": 0,
        "events_skipped": 0,
        "zones": [],  # [{"zone_id", "domain", "tenant_id"}] para refresh_daily_stats
    }

    for cf_zone in api.list_zones():
        zone_id = str(cf_zone["id"])
        domain = str(cf_zone["name"])
        try:
            tenant_id = upsert_zone(session, zone_id, domain, cfg)
            session.commit()

            state = session.get(PollState, zone_id)
            since = ensure_utc(state.last_ts) - overlap if state is not None else now - lookback

            rows = api.fetch_firewall(zone_id, since, now, limit)
            existing = fetch_existing_rays(ch, zone_id, since, now)
            to_insert: list[tuple] = []
            skipped = 0
            for ev in rows:
                row = normalize(ev, tenant_id, zone_id)
                ray = row[EVENTS_COLUMNS.index("cf_ray")]
                if ray and ray in existing:
                    skipped += 1
                    continue
                to_insert.append(row)

            if to_insert:
                ch.insert(EVENTS_TABLE, to_insert, column_names=EVENTS_COLUMNS)

            session.merge(PollState(zone_id=zone_id, last_ts=now))
            session.commit()

            summary["zones_ok"] += 1
            summary["events_fetched"] += len(rows)
            summary["events_inserted"] += len(to_insert)
            summary["events_skipped"] += skipped
            summary["zones"].append({
                "zone_id": zone_id,
                "domain": domain,
                "tenant_id": int(tenant_id),
            })
            log.info(
                "[poller] %s: %d eventos nuevos, %d duplicados omitidos",
                domain, len(to_insert), skipped,
            )
        except Exception as exc:  # una zona rota no debe parar al resto
            session.rollback()
            summary["zones_failed"] += 1
            log.error("[poller] %s: error en la zona, se continúa con el resto: %s", domain, exc)
            log.debug("[poller] %s: detalle", domain, exc_info=True)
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
    """Recalcula siem.daily_stats para los últimos `daily_stats_refresh_days` días UTC.

    Cada fila (day, tenant_id, zone_id) se reemplaza completa (ReplacingMergeTree),
    así que la operación es idempotente. Si falla la consulta HTTP de una zona/día
    se omite esa fila (no se escribe un 0 falso que pisaría el valor bueno).
    """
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
        day, _tenant_id, zone_id, threats, blocked, unique_ips = row
        ev_stats[(day, str(zone_id))] = {
            "threats": int(threats),
            "blocked": int(blocked),
            "unique_ips": int(unique_ips),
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
                updated_at,
            ))

    if out:
        ch.insert(DAILY_STATS_TABLE, out, column_names=DAILY_STATS_COLUMNS)
    log.info("[poller] daily_stats: %d filas actualizadas", len(out))
    return len(out)


def run_pass(
    cfg: dict[str, Any],
    *,
    api: Any,
    ch: Any,
    session: Any,
    now: datetime | None = None,
    log: logging.Logger = logger,
) -> dict[str, Any]:
    """Pasada completa: eventos de todas las zonas + refresco de daily_stats."""
    now = ensure_utc(now) if now is not None else utcnow()
    now = now.replace(microsecond=0)
    summary = poll_zones(cfg, api=api, ch=ch, session=session, now=now, log=log)
    try:
        summary["stats_rows"] = refresh_daily_stats(
            cfg, api=api, ch=ch, zones=summary["zones"], now=now, log=log,
        )
        summary["stats_failed"] = False
    except Exception as exc:
        log.error("[poller] error al refrescar daily_stats: %s", exc)
        summary["stats_rows"] = 0
        summary["stats_failed"] = True
    return summary


def _dry_run(cfg: dict[str, Any], token: str, now: datetime, log: logging.Logger) -> int:
    """Prueba de la API sin escribir en SQLite ni ClickHouse (solo lectura)."""
    cf = cfg.get("cloudflare") or {}
    limit = int(cf.get("fetch_limit", 1000))
    since = now - timedelta(hours=float(cf.get("lookback_hours", 24)))
    try:
        with CloudflareApi(token) as api:
            zones = api.list_zones()
            total = 0
            for z in zones:
                rows = api.fetch_firewall(str(z["id"]), since, now, limit)
                total += len(rows)
                print(f"[dry-run] {z['name']}: {len(rows)} eventos")
                for ev in rows[:1]:
                    normalize(ev, 0, str(z["id"]))
            print(f"[dry-run] total: {total} eventos; no se ha escrito nada")
    except Exception as exc:
        log.error("dry-run falló: %s", exc)
        return 1
    return 0


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python -m ingest.cf_poller", description=__doc__.splitlines()[0])
    parser.add_argument(
        "--dry-run", action="store_true",
        help="consulta la API de Cloudflare e imprime conteos sin escribir en las BD",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    # httpx registra cada petición HTTP a nivel INFO: demasiado ruido en journald.
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    log = logging.getLogger("siem.poller")

    try:
        cfg = load_config()
        # Overrides guardados desde Admin → Ajustes (si la BD existe; en --dry-run no se crea)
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
    if args.dry_run:
        return _dry_run(cfg, token, now, log)

    try:
        init_db()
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
        except Exception as exc:
            log.error("%s", exc)
            return 3
        try:
            apply_retention(ch, cfg)
        except Exception as exc:
            log.warning("no se pudo aplicar la retención configurada: %s", exc)
        try:
            with CloudflareApi(token) as api:
                summary = run_pass(cfg, api=api, ch=ch, session=session, now=now, log=log)
        except Exception as exc:
            log.error("[poller] fallo global de la pasada: %s", exc)
            return 1
        log.info(
            "[poller] resumen: zonas ok=%d fallidas=%d, eventos nuevos=%d, duplicados=%d, daily_stats=%d",
            summary["zones_ok"], summary["zones_failed"], summary["events_inserted"],
            summary["events_skipped"], summary["stats_rows"],
        )
        if summary["zones_failed"] or summary.get("stats_failed"):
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
