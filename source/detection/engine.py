"""Motor de detección: evalúa reglas YAML en SQL sobre ClickHouse.

Cada regla agrupa eventos de firewall (`siem.events`) por sus columnas
`group_by` y por bloques de `window_minutes`, y emite una detección cuando el
grupo supera `min_events`. Las detecciones se pasan a `detection.correlation`
para agruparlas en campañas y crear el contexto que consumirá la capa IA.

Las reglas viven en `config/rules/*.yaml` (formato Sigma simplificado). Todo lo
que va al SQL está validado (columnas y operadores permitidos) y parametrizado;
solo los enteros validados (`window_minutes`, `min_events`) se interpolan.

Uso: `python -m detection.engine [--window-hours N] [--no-feeds] [--dry-run]`
"""
from __future__ import annotations

import argparse
import logging
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from app.timeutils import ch_param, ensure_utc, utcnow

logger = logging.getLogger("siem.detect")

SEVERITIES = ("baja", "media", "alta", "critica")
SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITIES)}

ALLOWED_GROUP_COLUMNS = {
    "client_ip", "zone_id", "asn", "country", "path", "user_agent", "action", "rule_id", "method",
    "host", "status", "source", "path_template", "path_category", "query_keys",
    "ua_family", "ua_tool", "ip_prefix",
}
LIST_WHERE_KEYS = {
    "path_in", "action_in", "country_in", "method_in",
    "path_category_in", "query_key_in",
}
REGEX_WHERE_KEYS = {"path_regex", "ua_regex"}
ALLOWED_WHERE_KEYS = LIST_WHERE_KEYS | REGEX_WHERE_KEYS

MAX_WINDOW_MINUTES = 24 * 60
MAX_LIST_LEN = 100
MAX_REGEX_LEN = 500
MAX_DETECTIONS_PER_RULE = 500
MAX_COUNT_THRESHOLD = 1_000_000

_RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,60}$")


class RuleError(ValueError):
    """Regla YAML inválida."""


@dataclass
class Rule:
    id: str
    name: str
    description: str
    severity: str
    tags: list[str]
    where: dict[str, Any]
    group_by: list[str]
    window_minutes: int
    min_events: int

    @property
    def group_key(self) -> str:  # pragma: no cover - utilidad de depuración
        return ",".join(self.group_by)


@dataclass
class Detection:
    rule_id: str
    rule_name: str
    severity: str
    tags: list[str]
    zone_id: str
    tenant_id: int
    group_by: list[str]
    group_values: dict[str, Any]
    bucket: datetime
    count: int
    first_seen: datetime
    last_seen: datetime
    where: dict[str, Any] = field(default_factory=dict)
    window_minutes: int = 60

    @property
    def group_key(self) -> str:
        return ";".join(f"{k}={self.group_values.get(k, '')}" for k in self.group_by)

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "zone_id": self.zone_id,
            "tenant_id": self.tenant_id,
            "group_key": self.group_key,
            "group_values": self.group_values,
            "bucket": self.bucket,
            "count": self.count,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }


# --------------------------------------------------------------------------- reglas


def _as_int(value: Any, name: str, low: int, high: int) -> int:
    try:
        if isinstance(value, bool):
            raise ValueError
        number = int(value)
    except (TypeError, ValueError):
        raise RuleError(f"'{name}' debe ser un entero")
    if number < low or number > high:
        raise RuleError(f"'{name}' fuera de rango ({low}..{high})")
    return number


def _validate_str_list(value: Any, name: str, *, max_len: int = 300) -> list[str]:
    if not isinstance(value, list) or not value:
        raise RuleError(f"'{name}' debe ser una lista no vacía")
    if len(value) > MAX_LIST_LEN:
        raise RuleError(f"'{name}' tiene demasiados elementos (máx. {MAX_LIST_LEN})")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise RuleError(f"'{name}' solo admite cadenas no vacías")
        if len(item) > max_len:
            raise RuleError(f"'{name}': valor demasiado largo")
        out.append(item)
    return out


def validate_rule(raw: Any, source: str = "") -> Rule:
    """Valida un diccionario de regla y lo convierte en `Rule`."""
    prefix = f"{source}: " if source else ""
    if not isinstance(raw, dict):
        raise RuleError(f"{prefix}la regla debe ser un mapeo YAML")
    rule_id = str(raw.get("id") or "").strip()
    if not _RULE_ID_RE.match(rule_id):
        raise RuleError(f"{prefix}id no válido: {rule_id!r}")
    name = str(raw.get("name") or "").strip() or rule_id
    severity = str(raw.get("severity") or "").strip().lower()
    if severity not in SEVERITIES:
        raise RuleError(f"{prefix}{rule_id}: severity no válida ({severity!r}); usa {', '.join(SEVERITIES)}")
    tags_raw = raw.get("tags") or []
    tags = [str(t) for t in tags_raw] if isinstance(tags_raw, list) else []
    det = raw.get("detection")
    if not isinstance(det, dict):
        raise RuleError(f"{prefix}{rule_id}: falta 'detection'")
    stream = str(det.get("stream") or "firewall").strip().lower()
    if stream != "firewall":
        raise RuleError(f"{prefix}{rule_id}: stream no soportado ({stream!r}); solo 'firewall'")
    where_raw = det.get("where")
    if not isinstance(where_raw, dict) or not where_raw:
        raise RuleError(f"{prefix}{rule_id}: 'where' debe ser un mapeo no vacío")
    unknown = set(where_raw) - ALLOWED_WHERE_KEYS
    if unknown:
        raise RuleError(f"{prefix}{rule_id}: operadores no permitidos en where: {sorted(unknown)}")
    where: dict[str, Any] = {}
    for key, value in where_raw.items():
        if key in LIST_WHERE_KEYS:
            where[key] = _validate_str_list(value, key)
        elif key in REGEX_WHERE_KEYS:
            if not isinstance(value, str) or not value.strip() or len(value) > MAX_REGEX_LEN:
                raise RuleError(f"{prefix}{rule_id}: '{key}' debe ser una expresión regular corta")
            try:
                re.compile(value)
            except re.error as exc:
                raise RuleError(f"{prefix}{rule_id}: '{key}' no compila: {exc}")
            where[key] = value
    group_by_raw = det.get("group_by")
    if not isinstance(group_by_raw, list) or not group_by_raw:
        raise RuleError(f"{prefix}{rule_id}: 'group_by' debe ser una lista no vacía")
    group_by: list[str] = []
    for col in group_by_raw:
        if col not in ALLOWED_GROUP_COLUMNS:
            raise RuleError(f"{prefix}{rule_id}: columna no permitida en group_by: {col!r}")
        if col not in group_by:
            group_by.append(col)
    if "zone_id" not in group_by:
        raise RuleError(f"{prefix}{rule_id}: 'group_by' debe incluir zone_id")
    window_minutes = _as_int(det.get("window_minutes", 60), "window_minutes", 1, MAX_WINDOW_MINUTES)
    min_events = _as_int(det.get("min_events", 1), "min_events", 1, MAX_COUNT_THRESHOLD)
    return Rule(
        id=rule_id,
        name=name,
        description=str(raw.get("description") or "").strip(),
        severity=severity,
        tags=tags,
        where=where,
        group_by=group_by,
        window_minutes=window_minutes,
        min_events=min_events,
    )


def load_rules(rules_dir: Path | str) -> list[Rule]:
    """Carga las reglas habilitadas de `*.yaml` / `*.yml` (orden alfabético)."""
    directory = Path(rules_dir)
    if not directory.is_dir():
        raise RuleError(f"No existe el directorio de reglas: {directory}")
    rules: list[Rule] = []
    seen: set[str] = set()
    files = sorted(directory.glob("*.yaml")) + sorted(directory.glob("*.yml"))
    for path in files:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        if not isinstance(data, list):
            raise RuleError(f"{path.name}: el fichero debe contener una lista de reglas")
        for raw in data:
            if not isinstance(raw, dict):
                raise RuleError(f"{path.name}: cada regla debe ser un mapeo")
            if raw.get("enabled", True) is False:
                continue
            rule = validate_rule(raw, path.name)
            if rule.id in seen:
                raise RuleError(f"{path.name}: id de regla duplicado: {rule.id}")
            seen.add(rule.id)
            rules.append(rule)
    return rules


def parse_whitelist(raw: Any) -> dict[str, list[str]]:
    """Normaliza `detection.whitelist` de config.yaml a listas de cadenas."""
    raw = raw if isinstance(raw, dict) else {}
    out: dict[str, list[str]] = {"ips": [], "ua_regex": [], "paths": []}
    for key, target in (("exclude_ips", "ips"), ("exclude_paths", "paths"), ("exclude_ua_regex", "ua_regex")):
        values = raw.get(key) or []
        if not isinstance(values, list):
            raise RuleError(f"detection.whitelist.{key} debe ser una lista")
        for value in values:
            text = str(value).strip()
            if not text:
                continue
            if target == "ua_regex":
                try:
                    re.compile(text)
                except re.error as exc:
                    raise RuleError(f"detection.whitelist.{key}: regex no válida ({text!r}): {exc}")
            out[target].append(text)
    return out


# --------------------------------------------------------------------------- SQL


def where_clauses(
    where: dict[str, Any],
    whitelist: dict[str, list[str]] | None = None,
    prefix: str = "r",
) -> tuple[list[str], dict[str, Any]]:
    """Claúsulas SQL parametrizadas para un bloque `where` + whitelist."""
    clauses: list[str] = []
    params: dict[str, Any] = {}
    if "path_in" in where:
        clauses.append(f"path IN {{{prefix}_paths:Array(String)}}")
        params[f"{prefix}_paths"] = list(where["path_in"])
    if "path_regex" in where:
        clauses.append(f"match(path, {{{prefix}_path_re:String}})")
        params[f"{prefix}_path_re"] = where["path_regex"]
    if "ua_regex" in where:
        clauses.append(f"match(user_agent, {{{prefix}_ua_re:String}})")
        params[f"{prefix}_ua_re"] = where["ua_regex"]
    if "action_in" in where:
        clauses.append(f"action IN {{{prefix}_actions:Array(String)}}")
        params[f"{prefix}_actions"] = list(where["action_in"])
    if "country_in" in where:
        clauses.append(f"country IN {{{prefix}_countries:Array(String)}}")
        params[f"{prefix}_countries"] = list(where["country_in"])
    if "method_in" in where:
        clauses.append(f"method IN {{{prefix}_methods:Array(String)}}")
        params[f"{prefix}_methods"] = list(where["method_in"])
    if "path_category_in" in where:
        clauses.append(f"path_category IN {{{prefix}_categories:Array(String)}}")
        params[f"{prefix}_categories"] = list(where["path_category_in"])
    if "query_key_in" in where:
        clauses.append(f"hasAny(query_keys, {{{prefix}_query_keys:Array(String)}})")
        params[f"{prefix}_query_keys"] = list(where["query_key_in"])
    wl = whitelist or {}
    if wl.get("ips"):
        clauses.append("client_ip NOT IN {wl_ips:Array(String)}")
        params["wl_ips"] = list(wl["ips"])
    if wl.get("paths"):
        clauses.append("path NOT IN {wl_paths:Array(String)}")
        params["wl_paths"] = list(wl["paths"])
    for idx, regex in enumerate(wl.get("ua_regex") or []):
        name = f"wl_ua_{idx}"
        clauses.append(f"NOT match(user_agent, {{{name}:String}})")
        params[name] = regex
    return clauses, params


def build_query(
    rule: Rule,
    since: datetime,
    until: datetime,
    whitelist: dict[str, list[str]] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Construye (sql, parámetros) para evaluar una regla sobre `siem.events`."""
    clauses = [
        "datetime >= {ts_from:DateTime64(3,'UTC')}",
        "datetime < {ts_to:DateTime64(3,'UTC')}",
    ]
    wclauses, params = where_clauses(rule.where, whitelist)
    clauses.extend(wclauses)
    params["ts_from"] = ch_param(since)
    params["ts_to"] = ch_param(until)
    group_cols = ", ".join(rule.group_by)
    window = int(rule.window_minutes)
    min_events = int(rule.min_events)
    sql = (
        f"SELECT {group_cols}, toStartOfInterval(datetime, INTERVAL {window} MINUTE) AS bucket, "
        f"count() AS n, min(datetime) AS first_seen, max(datetime) AS last_seen, "
        f"any(tenant_id) AS tenant_id "
        f"FROM siem.events WHERE {' AND '.join(clauses)} "
        f"GROUP BY {group_cols}, bucket HAVING n >= {min_events} "
        f"ORDER BY last_seen DESC LIMIT {MAX_DETECTIONS_PER_RULE}"
    )
    return sql, params


def run_rules(
    ch: Any,
    rules: list[Rule],
    since: datetime,
    until: datetime,
    whitelist: dict[str, list[str]] | None = None,
) -> tuple[list[Detection], list[str]]:
    """Ejecuta las reglas contra ClickHouse. Devuelve (detecciones, errores).

    Un error en una regla no impide evaluar las demás.
    """
    detections: list[Detection] = []
    errors: list[str] = []
    for rule in rules:
        sql, params = build_query(rule, since, until, whitelist)
        try:
            rows = ch.query(sql, parameters=params).result_rows or []
        except Exception as exc:  # noqa: BLE001
            logger.exception("regla %s: error consultando ClickHouse", rule.id)
            errors.append(f"{rule.id}: {type(exc).__name__}: {exc}")
            continue
        g = len(rule.group_by)
        count_rows = 0
        for row in rows:
            if len(row) < g + 5:
                continue
            group_values: dict[str, Any] = {}
            for idx, col in enumerate(rule.group_by):
                value = row[idx]
                if col == "asn":
                    try:
                        value = int(value or 0)
                    except (TypeError, ValueError):
                        value = 0
                else:
                    value = str(value or "")
                group_values[col] = value
            zone_id = group_values.get("zone_id", "")
            if not zone_id:
                continue
            bucket = ensure_utc(row[g])
            first_seen = ensure_utc(row[g + 2])
            last_seen = ensure_utc(row[g + 3])
            try:
                tenant_id = int(row[g + 4] or 0)
            except (TypeError, ValueError):
                tenant_id = 0
            detections.append(
                Detection(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    tags=list(rule.tags),
                    zone_id=str(zone_id),
                    tenant_id=tenant_id,
                    group_by=list(rule.group_by),
                    group_values=group_values,
                    bucket=bucket,
                    count=int(row[g + 1] or 0),
                    first_seen=first_seen,
                    last_seen=last_seen,
                    where=dict(rule.where),
                    window_minutes=rule.window_minutes,
                )
            )
            count_rows += 1
        logger.info("regla %s: %d detecciones", rule.id, count_rows)
    return detections, errors


# --------------------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Detección SIEM-LXC: feeds IoC, reglas y campañas")
    parser.add_argument("--window-hours", type=int, default=None, help="Ventana a evaluar (por defecto config detection.window_hours o 26)")
    parser.add_argument("--no-feeds", action="store_true", help="No descargar feeds de IoC en esta pasada")
    parser.add_argument("--dry-run", action="store_true", help="Evalúa reglas y muestra campañas sin escribir en SQLite ni descargar feeds")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    from config_loader import BASE_DIR, load_config, load_env

    load_env()
    config = load_config()
    try:
        from app import settings as app_settings

        config = app_settings.apply_overrides(config)
    except Exception:  # noqa: BLE001 - sin ajustes en BD se usa el YAML tal cual
        pass
    cfg = config.get("detection") or {}
    try:
        whitelist = parse_whitelist(cfg.get("whitelist"))
        rules_dir = Path(cfg.get("rules_dir") or "config/rules")
        if not rules_dir.is_absolute():
            rules_dir = BASE_DIR / rules_dir
        rules = load_rules(rules_dir)
    except RuleError as exc:
        logger.error("Configuración/reglas inválidas: %s", exc)
        return 1
    logger.info("Reglas cargadas: %s", ", ".join(r.id for r in rules) or "(ninguna)")
    window_hours = args.window_hours if args.window_hours is not None else int(cfg.get("window_hours") or 26)
    if window_hours < 1 or window_hours > 24 * 30:
        logger.error("--window-hours fuera de rango (1..720)")
        return 2

    until = utcnow().replace(microsecond=0)
    since = until - timedelta(hours=window_hours)

    from app.db import get_clickhouse_client, get_sqlite_session
    from app.migrations import ensure_schema

    ensure_schema()
    feeds_summary: dict[str, Any] = {}
    try:
        with get_sqlite_session() as session:
            if not args.no_feeds and not args.dry_run and cfg.get("feeds_enabled", True):
                from detection.feeds import run_feeds

                feeds_summary = run_feeds(session)
            try:
                ch = get_clickhouse_client()
            except Exception as exc:  # noqa: BLE001
                logger.error("No se puede conectar a ClickHouse: %s", exc)
                return 1
            try:
                from detection import correlation
                from app.models import Tenant, Zone

                # Zonas/tenants visibles: las reglas agrupan por zone_id; el tenant sale del evento.
                result = correlation.run_detection(
                    session,
                    ch,
                    rules,
                    since,
                    until,
                    whitelist=whitelist,
                    dry_run=args.dry_run,
                    config=config,
                )
            finally:
                close = getattr(ch, "close", None)
                if callable(close):
                    close()
    except Exception:  # noqa: BLE001
        logger.exception("Fallo inesperado en la detección")
        return 1

    for name, res in feeds_summary.items():
        if res.get("error"):
            logger.warning("feed %s: %s", name, res["error"])
    logger.info(
        "Detección terminada: %d detecciones, %d campañas nuevas, %d ya existentes (%s)",
        result["detections"],
        result["created_count"],
        result["skipped_count"],
        ", ".join(result["created_ids"]) or "ninguna",
    )
    for item in result.get("campaigns", []):
        logger.info(
            "  campaña %s: zona=%s severidad=%s eventos=%s reglas=%s",
            item.get("id") or "(dry-run)",
            item.get("zone_id"),
            item.get("severity"),
            item.get("event_count"),
            ",".join(item.get("rule_ids") or []),
        )
    if result["errors"]:
        for err in result["errors"]:
            logger.error("error de regla: %s", err)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
