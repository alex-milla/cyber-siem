"""Matriz de disponibilidad de campos Cloudflare (`config/field_availability.yaml`).

El fichero lo genera `python -m ingest.cf_poller --probe-fields`; este módulo es el
único cargador y también define las listas candidatas y la resolución de campos por
zona. Sin matriz (o con entradas incompletas) se usa la query mínima actual: nunca
se activa un campo a ciegas.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from config_loader import BASE_DIR

FIELD_AVAILABILITY_FILENAME = "field_availability.yaml"
HEADER = (
    "# GENERADO por `python -m ingest.cf_poller --probe-fields`. NO EDITAR A MANO.\n"
    "# Matriz de disponibilidad de campos Cloudflare por zona (fase 0).\n"
)

# Campos actuales verificados (mínimo garantizado si no hay matriz).
FW_BASE_FIELDS: tuple[str, ...] = (
    "datetime", "action", "source", "ruleId", "clientIp", "clientAsn",
    "clientASNDescription", "clientCountryName", "clientRequestPath", "userAgent",
    "rayName",
)

# Campos candidatos de firewallEventsAdaptive (fase 0, máximo 8 por query de sondeo).
FW_CANDIDATE_FIELDS: tuple[str, ...] = (
    "clientRequestHTTPHost",
    "clientRequestQuery",
    "clientRequestHTTPMethodName",
    "clientRequestHTTPProtocol",
    "clientRequestScheme",
    "clientRefererHost",
    "clientRefererPath",
    "clientRefererQuery",
    "edgeResponseStatus",
    "originResponseStatus",
    "source",
    "rulesetId",
    "description",
    "ref",
    "kind",
    "clientIPClass",
    "edgeColoName",
    "sampleInterval",
    "matchIndex",
    "originatorRayName",
    "botScore",
    "botScoreSrcName",
    "wafAttackScore",
    "leakedCredentialCheckResult",
)

# Dimensiones lógicas candidatas de httpRequestsAdaptiveGroups -> campo GraphQL.
HTTP_CANDIDATE_DIMENSIONS: dict[str, str] = {
    "host": "clientRequestHTTPHost",
    "method": "clientRequestHTTPMethodName",
    "status": "edgeResponseStatus",
    "country": "clientCountryName",
    "path": "clientRequestPath",
}

# Campos v2 que realmente existen en siem.events (los demás candidatos se sondean
# para documentar el plan, pero no se persisten en esta fase).
FW_INGESTED_FIELDS: tuple[str, ...] = (
    "clientRequestHTTPHost",
    "clientRequestQuery",
    "clientRequestHTTPMethodName",
    "clientRequestHTTPProtocol",
    "clientRequestScheme",
    "clientRefererHost",
    "clientRefererPath",
    "edgeResponseStatus",
    "originResponseStatus",
    "source",
    "rulesetId",
    "description",
    "kind",
    "clientIPClass",
    "edgeColoName",
    "sampleInterval",
)

AVAILABILITY_STATES = ("ok", "empty", "denied", "unknown_field", "error")


def availability_path() -> Path:
    """Ruta efectiva del YAML generado (`SIEM_FIELD_AVAILABILITY_PATH` en tests)."""
    override = (os.environ.get("SIEM_FIELD_AVAILABILITY_PATH") or "").strip()
    if override:
        return Path(override)
    return Path(BASE_DIR) / "config" / FIELD_AVAILABILITY_FILENAME


def load_availability(path: Path | str | None = None) -> tuple[dict[str, Any], list[str]]:
    """Carga la matriz. Devuelve `(datos, avisos)`; nunca lanza por fichero ausente.

    Un YAML inválido se devuelve como matriz vacía con aviso visible en la pasada.
    """
    p = Path(path) if path is not None else availability_path()
    if not p.is_file():
        return {"generated_at": "", "zones": []}, [
            f"Sin matriz de campos ({p.name}); se usa la lista mínima de campos de firewall."
        ]
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception as exc:  # noqa: BLE001 - la ingesta sigue con la lista mínima
        return {"generated_at": "", "zones": []}, [f"Matriz de campos ilegible ({p.name}): {type(exc).__name__}"]
    if not isinstance(raw, dict):
        return {"generated_at": "", "zones": []}, [f"Matriz de campos inválida ({p.name}): se esperaba un mapeo YAML"]
    zones = raw.get("zones")
    if not isinstance(zones, list):
        zones = []
    return {"generated_at": str(raw.get("generated_at") or ""), "zones": zones}, []


def _zone_entry(matrix: dict[str, Any], zone_id: str, domain: str | None = None) -> dict[str, Any] | None:
    for item in matrix.get("zones") or []:
        if not isinstance(item, dict):
            continue
        if str(item.get("zone_id") or "") == str(zone_id):
            return item
        if domain and str(item.get("domain") or "") == str(domain):
            return item
    return None


def zone_fields(
    matrix: dict[str, Any], zone_id: str, domain: str | None = None
) -> tuple[tuple[str, ...], bool]:
    """Campos de firewallEventsAdaptive a pedir para una zona.

    Devuelve `(campos, tiene_matriz)`. Los campos base actuales siempre están;
    de los candidatos solo entran `ok`/`empty` y únicamente los que la ingesta v2
    sabe normalizar. `denied`/`unknown_field`/`error` se excluyen.
    """
    entry = _zone_entry(matrix, zone_id, domain)
    if entry is None:
        return FW_BASE_FIELDS, False
    statuses = entry.get("fields") if isinstance(entry.get("fields"), dict) else {}
    fields: list[str] = list(FW_BASE_FIELDS)
    for name in FW_CANDIDATE_FIELDS:
        if name in FW_BASE_FIELDS or name not in FW_INGESTED_FIELDS:
            continue
        if str(statuses.get(name) or "") in ("ok", "empty"):
            fields.append(name)
    return tuple(fields), True


def http_dimensions(
    matrix: dict[str, Any], zone_id: str, domain: str | None = None
) -> dict[str, bool]:
    """Dimensiones lógicas de http_agg_hourly disponibles (`ok`/`empty`) por zona."""
    entry = _zone_entry(matrix, zone_id, domain)
    if entry is None:
        return {name: False for name in HTTP_CANDIDATE_DIMENSIONS}
    statuses = entry.get("http_requests_adaptive_groups")
    if not isinstance(statuses, dict):
        statuses = entry.get("http_dimensions") if isinstance(entry.get("http_dimensions"), dict) else {}
    return {
        name: str(statuses.get(name) or "") in ("ok", "empty")
        for name in HTTP_CANDIDATE_DIMENSIONS
    }


def cursor_supported(matrix: dict[str, Any], zone_id: str, domain: str | None = None) -> bool:
    """True solo si el sondeo confirmó `rayName_gt` + orderBy por rayName."""
    entry = _zone_entry(matrix, zone_id, domain)
    if entry is None:
        return False
    caps = entry.get("capabilities") if isinstance(entry.get("capabilities"), dict) else {}
    return str(caps.get("firewall_cursor_rayName_gt") or "") == "ok"


def http_time_field(matrix: dict[str, Any], zone_id: str, domain: str | None = None) -> str:
    """Dimensión temporal confirmada para httpRequestsAdaptiveGroups ('' si ninguna)."""
    entry = _zone_entry(matrix, zone_id, domain)
    if entry is None:
        return ""
    caps = entry.get("capabilities") if isinstance(entry.get("capabilities"), dict) else {}
    time_caps = caps.get("http_time") if isinstance(caps.get("http_time"), dict) else {}
    if str(time_caps.get("datetime") or "") == "ok":
        return "datetime"
    if str(time_caps.get("datetimeHour") or "") == "ok":
        return "datetimeHour"
    return ""


def write_availability(data: dict[str, Any], path: Path | str | None = None) -> Path:
    """Escribe la matriz generada de forma atómica con cabecera de no editar."""
    p = Path(path) if path is not None else availability_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    body = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, default_flow_style=False)
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(HEADER + body, encoding="utf-8")
    tmp.replace(p)
    return p


def build_availability(
    zones: list[dict[str, Any]], *, generated_at: datetime | None = None
) -> dict[str, Any]:
    now = generated_at or datetime.now(timezone.utc)
    return {
        "generated_at": now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "zones": zones,
    }
