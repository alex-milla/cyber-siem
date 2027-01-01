"""Sondeo de solo lectura de campos Cloudflare (fase 0).

`python -m ingest.cf_poller --probe-fields [--zone DOMINIO]`

Prueba los campos candidatos en grupos de <=8; si un grupo falla, repite campo a
campo para aislar el culpable. No toca ClickHouse ni SQLite, no avanza checkpoints
y no imprime valores de eventos (ni queries ni IPs).
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from ingest.fields import (
    FW_BASE_FIELDS,
    FW_CANDIDATE_FIELDS,
    HTTP_CANDIDATE_DIMENSIONS,
    build_availability,
)

logger = logging.getLogger("siem.poller.probe")

PROBE_GROUP_SIZE = 8
PROBE_LIMIT = 5
PROBE_WINDOW_HOURS = 6

_UNKNOWN_TOKENS = (
    "unknown field", "cannot query field", "does not exist", "unknown argument",
    "field doesn't exist", "no such field", "undefined field",
)
_DENIED_TOKENS = (
    "not authorized", "unauthorized", "forbidden", "permission", "access denied",
    "not allowed", "not enabled", "entitlement", "plan", "authz", "not permitted",
    "does not have access",
)


def _errors_text(body: Any) -> str:
    if not isinstance(body, dict):
        return ""
    errors = body.get("errors")
    if isinstance(errors, dict):
        errors = [errors]
    if not isinstance(errors, list):
        return ""
    parts: list[str] = []
    for err in errors:
        if isinstance(err, dict):
            parts.append(str(err.get("message") or err.get("code") or err))
        else:
            parts.append(str(err))
    return "; ".join(parts)[:500]


def classify_error(message: str) -> str:
    """Clasifica un error GraphQL del sondeo en denied/unknown_field/error."""
    low = str(message or "").lower()
    if any(tok in low for tok in _UNKNOWN_TOKENS):
        return "unknown_field"
    if any(tok in low for tok in _DENIED_TOKENS):
        return "denied"
    return "error"


def _has_value(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, dict, tuple, set)):
        return bool(value)
    if isinstance(value, bool):
        return True
    if isinstance(value, (int, float)):
        return value != 0
    return True


def _field_state(rows: list[dict[str, Any]], field: str) -> str:
    for row in rows:
        if isinstance(row, dict) and _has_value(row.get(field)):
            return "ok"
    return "empty"


def _fw_query(fields: list[str]) -> str:
    selection = "\n        ".join(fields)
    return (
        "query($zone: string, $since: Time, $until: Time, $limit: Int) {\n"
        "  viewer { zones(filter: {zoneTag: $zone}) {\n"
        "    firewallEventsAdaptive(\n"
        "      filter: {datetime_geq: $since, datetime_lt: $until}\n"
        "      limit: $limit orderBy: [datetime_ASC]\n"
        "    ) {\n        " + selection + "\n    }\n"
        "  } }\n}"
    )


def _http_query(dimensions: list[str]) -> str:
    fields = ["count"] + [HTTP_CANDIDATE_DIMENSIONS[d] for d in dimensions]
    selection = "\n        ".join(dict.fromkeys(fields))
    return (
        "query($zone: string, $since: Time, $until: Time, $limit: Int) {\n"
        "  viewer { zones(filter: {zoneTag: $zone}) {\n"
        "    httpRequestsAdaptiveGroups(filter: {datetime_geq: $since, datetime_lt: $until}, limit: $limit) {\n"
        "        " + selection + "\n"
        "    }\n"
        "  } }\n}"
    )


def _rows_from(data: dict[str, Any], dataset: str) -> list[dict[str, Any]]:
    viewer = data.get("viewer") if isinstance(data, dict) else None
    zones = (viewer or {}).get("zones") or []
    if not zones:
        return []
    rows = zones[0].get(dataset) or []
    return [r for r in rows if isinstance(r, dict)]


def _call(api: Any, query: str, variables: dict[str, Any]) -> tuple[list[dict[str, Any]] | None, str, str]:
    """Devuelve (filas, estado_error, mensaje). Sin valores de eventos."""
    try:
        data = api._post_graphql(query, variables)
    except Exception as exc:  # noqa: BLE001 - se clasifica y se sigue con el resto
        msg = str(exc)[:500]
        return None, classify_error(msg), msg
    return _rows_from(data, "firewallEventsAdaptive" if "firewallEventsAdaptive" in query else "httpRequestsAdaptiveGroups"), "", ""


def _probe_cursor_capability(
    api: Any, *, zone_id: str, since: datetime, until: datetime, limit: int,
) -> str:
    """Prueba `rayName_gt` + orderBy [datetime_ASC, rayName_ASC] en firewall."""
    query = (
        "query($zone: string, $since: Time, $until: Time, $limit: Int, $ray: String) {\n"
        "  viewer { zones(filter: {zoneTag: $zone}) {\n"
        "    firewallEventsAdaptive(\n"
        "      filter: {datetime_geq: $since, datetime_lt: $until, rayName_gt: $ray}\n"
        "      limit: $limit orderBy: [datetime_ASC, rayName_ASC]\n"
        "    ) {\n        datetime\n        rayName\n    }\n"
        "  } }\n}"
    )
    rows, state, _msg = _call(api, query, {
        "zone": zone_id, "since": since.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "until": until.strftime("%Y-%m-%dT%H:%M:%SZ"), "limit": 1, "ray": "",
    })
    return "ok" if rows is not None else (state or "error")


def _probe_time_capability(
    api: Any, *, zone_id: str, since: datetime, until: datetime, field: str,
) -> str:
    """Prueba una dimensión temporal (`datetime` / `datetimeHour`) en HTTP groups."""
    query = (
        "query($zone: string, $since: Time, $until: Time, $limit: Int) {\n"
        "  viewer { zones(filter: {zoneTag: $zone}) {\n"
        "    httpRequestsAdaptiveGroups(\n"
        "      filter: {datetime_geq: $since, datetime_lt: $until}, limit: $limit\n"
        "    ) {\n        count\n        " + field + "\n    }\n"
        "  } }\n}"
    )
    rows, state, _msg = _call(api, query, {
        "zone": zone_id, "since": since.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "until": until.strftime("%Y-%m-%dT%H:%M:%SZ"), "limit": 1,
    })
    return "ok" if rows is not None else (state or "error")


def _probe_group(
    api: Any, *, zone_id: str, since: datetime, until: datetime, limit: int,
    fields: list[str], dataset: str, labels: list[str] | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    """Prueba un grupo; si falla, aísla campo a campo. Devuelve (estados, detalles)."""
    if dataset == "firewall":
        labels = labels or list(fields)
        key_fields = list(fields)
        query = _fw_query(list(fields))
    else:
        labels = list(fields)  # dimensiones lógicas
        key_fields = [HTTP_CANDIDATE_DIMENSIONS[label] for label in labels]
        query = _http_query(labels)
    rows, state, _msg = _call(api, query, {
        "zone": zone_id, "since": since.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "until": until.strftime("%Y-%m-%dT%H:%M:%SZ"), "limit": limit,
    })
    if rows is not None:
        return {label: _field_state(rows, field) for label, field in zip(labels, key_fields)}, {}
    statuses: dict[str, str] = {}
    details: dict[str, str] = {}
    for label, field in zip(labels, key_fields):
        if dataset == "firewall":
            one_query = _fw_query([field])
        else:
            one_query = _http_query([label])
        one_rows, one_state, one_msg = _call(api, one_query, {
            "zone": zone_id, "since": since.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "until": until.strftime("%Y-%m-%dT%H:%M:%SZ"), "limit": limit,
        })
        if one_rows is not None:
            statuses[label] = _field_state(one_rows, field)
        else:
            statuses[label] = one_state or "error"
            details[label] = one_msg
    return statuses, details


def _groups(items: list[str], size: int = PROBE_GROUP_SIZE) -> list[list[str]]:
    return [items[i:i + size] for i in range(0, len(items), size)]


def probe_zone(
    api: Any,
    cf_zone: dict[str, Any],
    *,
    now: datetime,
    limit: int = PROBE_LIMIT,
    window_hours: float = PROBE_WINDOW_HOURS,
) -> dict[str, Any]:
    """Sondea una zona y devuelve su entrada de matriz (sin valores de muestra)."""
    zone_id = str(cf_zone.get("id") or "")
    domain = str(cf_zone.get("name") or "")
    until = now.astimezone(timezone.utc).replace(microsecond=0)
    since = until - timedelta(hours=float(window_hours))
    # Los campos base actuales se incluyen en cada query de firewall para que sea
    # una consulta realista; los candidatos se agrupan de 8 en 8.
    base = [f for f in FW_BASE_FIELDS if f != "source"]
    candidates = [f for f in FW_CANDIDATE_FIELDS if f not in base]
    fw_fields: dict[str, str] = {}
    fw_details: dict[str, str] = {}
    for group in _groups(candidates):
        query_fields = list(dict.fromkeys(base + group))
        statuses, details = _probe_group(
            api, zone_id=zone_id, since=since, until=until, limit=limit,
            fields=query_fields, dataset="firewall", labels=query_fields,
        )
        for field in group:
            fw_fields[field] = statuses.get(field, "error")
        for field in group:
            if field in details:
                fw_details[field] = details[field]
    # Si source no estaba en candidatos (no es el caso) se marca igualmente.
    for field in FW_CANDIDATE_FIELDS:
        if field in base and field not in fw_fields:
            fw_fields[field] = "ok"

    http_fields: dict[str, str] = {}
    http_details: dict[str, str] = {}
    dims = list(HTTP_CANDIDATE_DIMENSIONS)
    for group in _groups(dims):
        statuses, details = _probe_group(
            api, zone_id=zone_id, since=since, until=until, limit=limit,
            fields=group, dataset="http",
        )
        http_fields.update({k: statuses.get(k, "error") for k in group})
        http_details.update(details)

    capabilities = {
        "firewall_cursor_rayName_gt": _probe_cursor_capability(
            api, zone_id=zone_id, since=since, until=until, limit=limit,
        ),
        "http_time": {
            "datetime": _probe_time_capability(
                api, zone_id=zone_id, since=since, until=until, field="datetime",
            ),
            "datetimeHour": _probe_time_capability(
                api, zone_id=zone_id, since=since, until=until, field="datetimeHour",
            ),
        },
    }
    return {
        "zone_id": zone_id,
        "domain": domain,
        "window": {
            "from": since.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "to": until.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "limit": int(limit),
        },
        "fields": fw_fields,
        "field_errors": {k: v[:300] for k, v in fw_details.items()},
        "http_requests_adaptive_groups": http_fields,
        "http_dimension_errors": {k: v[:300] for k, v in http_details.items()},
        "capabilities": capabilities,
    }


def probe_all(
    api: Any,
    *,
    now: datetime | None = None,
    zone_filter: str | None = None,
    limit: int = PROBE_LIMIT,
    window_hours: float = PROBE_WINDOW_HOURS,
) -> dict[str, Any]:
    """Sondea todas las zonas del token (o una) y devuelve la matriz completa."""
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    zones = api.list_zones()
    if zone_filter:
        wanted = str(zone_filter).strip().lower()
        zones = [
            z for z in zones
            if str(z.get("name") or "").lower() == wanted or str(z.get("id") or "").lower() == wanted
        ]
        if not zones:
            raise ValueError(f"No hay ninguna zona del token que coincida con {zone_filter!r}")
    entries = [
        probe_zone(api, z, now=now, limit=limit, window_hours=window_hours)
        for z in zones
    ]
    return build_availability(entries, generated_at=now)


def summary_lines(matrix: dict[str, Any]) -> list[str]:
    """Resumen por consola; solo estados, nunca valores de eventos."""
    lines = [f"Matriz de campos generada: {matrix.get('generated_at', '')}"]
    for zone in matrix.get("zones") or []:
        lines.append(f"- {zone.get('domain')} ({zone.get('zone_id')})")
        for field, state in (zone.get("fields") or {}).items():
            lines.append(f"    {field}: {state}")
        for dim, state in (zone.get("http_requests_adaptive_groups") or {}).items():
            lines.append(f"    http_agg.{dim}: {state}")
        caps = zone.get("capabilities") if isinstance(zone.get("capabilities"), dict) else {}
        if caps:
            lines.append(
                f"    capability.firewall_cursor_rayName_gt: "
                f"{caps.get('firewall_cursor_rayName_gt', '—')}"
            )
            http_time = caps.get("http_time") if isinstance(caps.get("http_time"), dict) else {}
            for field, state in http_time.items():
                lines.append(f"    capability.http_time.{field}: {state}")
    return lines
