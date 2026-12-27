"""Ajustes editables desde la consola (Admin → Ajustes).

Se guardan en SQLite (`app_setting`) como *overrides* tipados sobre
`config/config.yaml`: si una clave no está en la BD se usa el valor del YAML.
`apply_overrides(cfg)` devuelve una copia del diccionario de configuración con
los overrides aplicados; lo usan el poller, el motor de detección y el informe
semanal. El intervalo del poller además se aplica al timer systemd mediante un
drop-in (`siem-poller.timer.d/override.conf`) + `daemon-reload` + `restart`.
"""
from __future__ import annotations

import copy
import ipaddress
import json
import logging
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from sqlmodel import select

from app.timeutils import utcnow

logger = logging.getLogger("siem.settings")

SECTION_LABELS = {
    "cloudflare": "Ingesta Cloudflare (poller)",
    "detection": "Detección",
    "reports": "Informes",
}


@dataclass(frozen=True)
class SettingSpec:
    key: str
    path: tuple[str, ...]
    kind: str  # int | bool | list | regex_list
    default: Any
    label: str
    section: str
    help: str = ""
    minimum: int | None = None
    maximum: int | None = None


SPECS: list[SettingSpec] = [
    SettingSpec(
        "cloudflare.poll_interval_min", ("cloudflare", "poll_interval_min"), "int", 60,
        "Cada cuántos minutos sincronizar Cloudflare", "cloudflare",
        "5–1440. Al guardar se re-programa siem-poller.timer (systemd).", 5, 1440,
    ),
    SettingSpec(
        "cloudflare.fetch_limit", ("cloudflare", "fetch_limit"), "int", 1000,
        "Tamaño de página de eventos (fetch_limit)", "cloudflare",
        "100–10000. Eventos máximos por página al consultar firewallEventsAdaptive.", 100, 10000,
    ),
    SettingSpec(
        "cloudflare.lookback_hours", ("cloudflare", "lookback_hours"), "int", 24,
        "Lookback inicial (horas)", "cloudflare",
        "1–168. Solo se usa si una zona no tiene checkpoint todavía.", 1, 168,
    ),
    SettingSpec(
        "cloudflare.overlap_minutes", ("cloudflare", "overlap_minutes"), "int", 10,
        "Solape hacia atrás (minutos)", "cloudflare",
        "0–120. Se re-consulta para no perder eventos con retraso (dedupe por cf_ray).", 0, 120,
    ),
    SettingSpec(
        "cloudflare.daily_stats_refresh_days", ("cloudflare", "daily_stats_refresh_days"), "int", 2,
        "Días a recalcular en daily_stats", "cloudflare",
        "1–14. Cada pasada recalcula los últimos N días UTC.", 1, 14,
    ),
    SettingSpec(
        "detection.window_hours", ("detection", "window_hours"), "int", 26,
        "Ventana de evaluación (horas)", "detection",
        "1–720. La detección diaria evalúa esta ventana (con solape respecto a la pasada anterior).", 1, 720,
    ),
    SettingSpec(
        "detection.feeds_enabled", ("detection", "feeds_enabled"), "bool", True,
        "Descargar feeds de IoC en cada pasada", "detection",
        "TweetFeed, OpenPhish y listas de agentic-attack-detections.",
    ),
    SettingSpec(
        "detection.whitelist.exclude_ips", ("detection", "whitelist", "exclude_ips"), "list", [],
        "IPs excluidas (infraestructura propia)", "detection",
        "Una por línea. No cuentan para las reglas (p. ej. la IP del origin).",
    ),
    SettingSpec(
        "detection.whitelist.exclude_ua_regex", ("detection", "whitelist", "exclude_ua_regex"), "regex_list", [],
        "User-Agents excluidos (regex)", "detection",
        "Uno por línea; se valida la expresión regular. No cuentan para las reglas.",
    ),
    SettingSpec(
        "detection.whitelist.exclude_paths", ("detection", "whitelist", "exclude_paths"), "list", [],
        "Paths excluidos", "detection",
        "Uno por línea (p. ej. /wp-cron.php). No cuentan para las reglas.",
    ),
    SettingSpec(
        "reports.ai_summary", ("reports", "ai_summary"), "bool", True,
        "Resumen ejecutivo con IA en el informe semanal", "reports",
        "Se puede desactivar también con SIEM_REPORTS_AI=0 o --no-ai.",
    ),
]
SPECS_BY_KEY: dict[str, SettingSpec] = {s.key: s for s in SPECS}


class SettingsError(ValueError):
    """Valor de ajuste inválido."""


# --------------------------------------------------------------------------- codificación / validación


def _lines(raw: Any) -> list[str]:
    if isinstance(raw, (list, tuple)):
        items = [str(x).strip() for x in raw]
    else:
        items = [line.strip() for line in str(raw or "").splitlines()]
    return [item for item in items if item]


def parse_input(spec: SettingSpec, raw: Any) -> Any:
    """Valida y normaliza un valor recibido del formulario. Lanza SettingsError."""
    if spec.kind == "int":
        try:
            value = int(str(raw).strip())
        except (TypeError, ValueError):
            raise SettingsError(f"«{spec.label}»: debe ser un número entero.")
        if (spec.minimum is not None and value < spec.minimum) or (spec.maximum is not None and value > spec.maximum):
            raise SettingsError(f"«{spec.label}»: debe estar entre {spec.minimum} y {spec.maximum}.")
        return value
    if spec.kind == "bool":
        if isinstance(raw, bool):
            return raw
        text = str(raw if raw is not None else "").strip().lower()
        if text in ("1", "true", "on", "yes", "si", "sí"):
            return True
        if text in ("0", "false", "off", "no", ""):
            return False
        raise SettingsError(f"«{spec.label}»: valor booleano no válido.")
    if spec.kind in ("list", "regex_list"):
        items = _lines(raw)
        if len(items) > 100:
            raise SettingsError(f"«{spec.label}»: máximo 100 entradas.")
        for item in items:
            if len(item) > 300:
                raise SettingsError(f"«{spec.label}»: entrada demasiado larga (máx. 300).")
        if spec.kind == "regex_list":
            for item in items:
                try:
                    re.compile(item)
                except re.error as exc:
                    raise SettingsError(f"«{spec.label}»: regex no válida ({item!r}): {exc}")
            return items
        if spec.key.endswith("exclude_ips"):
            normalized: list[str] = []
            for item in items:
                try:
                    normalized.append(str(ipaddress.ip_address(item)))
                except ValueError:
                    raise SettingsError(f"«{spec.label}»: IP no válida ({item!r}).")
            return normalized
        return items
    raise SettingsError(f"Tipo de ajuste no soportado: {spec.kind}")


def encode_value(spec: SettingSpec, value: Any) -> str:
    if spec.kind == "int":
        return str(int(value))
    if spec.kind == "bool":
        return "true" if value else "false"
    return json.dumps(list(value or []), ensure_ascii=False)


def decode_value(spec: SettingSpec, encoded: str) -> Any:
    if spec.kind == "int":
        return int(str(encoded).strip())
    if spec.kind == "bool":
        return str(encoded).strip().lower() in ("1", "true", "on", "yes")
    try:
        data = json.loads(encoded or "[]")
    except ValueError:
        data = []
    return list(data) if isinstance(data, list) else []


# --------------------------------------------------------------------------- lectura / escritura en BD


def _get_path(cfg: dict[str, Any], path: tuple[str, ...], default: Any) -> Any:
    node: Any = cfg
    for part in path:
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return node


def _set_path(cfg: dict[str, Any], path: tuple[str, ...], value: Any) -> None:
    node = cfg
    for part in path[:-1]:
        if not isinstance(node.get(part), dict):
            node[part] = {}
        node = node[part]
    node[path[-1]] = value


def _has_db_file() -> bool:
    """True si la BD SQLite ya existe (sin crear directorios ni el fichero)."""
    try:
        raw = (os.environ.get("SQLITE_PATH") or "").strip()
        if raw:
            return Path(raw).is_file()
        from config_loader import BASE_DIR

        return (Path(BASE_DIR) / "data" / "siem.db").is_file()
    except Exception:  # noqa: BLE001
        return False


def load_overrides(session: Any = None) -> dict[str, str]:
    """Overrides crudos guardados en BD (clave -> valor codificado)."""
    from app.db import get_sqlite_session
    from app.models import AppSetting

    own = session is None
    if own and not _has_db_file():
        return {}  # no crear la BD solo por leer ajustes (p. ej. en --dry-run)
    if own:
        session = get_sqlite_session()
    try:
        return {str(row.key): str(row.value) for row in session.exec(select(AppSetting)).all()}
    except Exception:  # noqa: BLE001 - BD antigua sin la tabla: sin overrides
        return {}
    finally:
        if own:
            try:
                session.close()
            except Exception:  # noqa: BLE001
                pass


def base_config() -> dict[str, Any]:
    try:
        from config_loader import load_config

        cfg = load_config()
        return cfg if isinstance(cfg, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def effective_settings(session: Any = None, *, cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Valor efectivo de cada ajuste: override en BD > valor en config.yaml > defecto."""
    raw = load_overrides(session)
    base = cfg if cfg is not None else base_config()
    out: dict[str, Any] = {}
    for spec in SPECS:
        if spec.key in raw:
            try:
                out[spec.key] = decode_value(spec, raw[spec.key])
                continue
            except (TypeError, ValueError):
                pass
        yaml_val = _get_path(base, spec.path, None)
        if yaml_val is not None:
            try:
                out[spec.key] = parse_input(spec, yaml_val)
                continue
            except SettingsError:
                pass
        out[spec.key] = copy.deepcopy(spec.default)
    return out


def apply_overrides(cfg: dict[str, Any] | None, session: Any = None) -> dict[str, Any]:
    """Copia de `cfg` con los overrides de BD aplicados (si la BD no existe, `cfg` tal cual)."""
    result = copy.deepcopy(cfg) if isinstance(cfg, dict) else {}
    try:
        raw = load_overrides(session)
    except Exception:  # noqa: BLE001
        return result
    for key, encoded in raw.items():
        spec = SPECS_BY_KEY.get(key)
        if spec is None:
            continue
        try:
            value = parse_input(spec, decode_value(spec, encoded))
        except (SettingsError, TypeError, ValueError):
            logger.warning("ajuste %s con valor inválido en BD; se ignora", key)
            continue
        _set_path(result, spec.path, value)
    return result


def save_settings(session: Any, submitted: dict[str, Any]) -> list[str]:
    """Valida y guarda los ajustes enviados. Devuelve lista de errores (vacía si OK)."""
    from app.models import AppSetting

    values: dict[str, Any] = {}
    errors: list[str] = []
    for spec in SPECS:
        if spec.key not in submitted:
            continue
        try:
            values[spec.key] = parse_input(spec, submitted[spec.key])
        except SettingsError as exc:
            errors.append(str(exc))
    if errors:
        return errors
    now = utcnow()
    for key, value in values.items():
        row = session.get(AppSetting, key)
        if row is None:
            row = AppSetting(key=key)
        row.value = encode_value(SPECS_BY_KEY[key], value)
        row.updated_at = now
        session.add(row)
    session.commit()
    return []


# --------------------------------------------------------------------------- timer systemd del poller


def systemd_dir() -> Path:
    override = (os.environ.get("SIEM_SYSTEMD_DIR") or "").strip()
    return Path(override) if override else Path("/etc/systemd/system")


def poller_override_path(systemd_dir_path: Path | str | None = None) -> Path:
    base = Path(systemd_dir_path) if systemd_dir_path is not None else systemd_dir()
    return base / "siem-poller.timer.d" / "override.conf"


def poller_override_text(interval_min: int) -> str:
    interval = int(interval_min)
    return (
        "# Generado por SIEM-LXC (Admin → Ajustes). No editar a mano.\n"
        "[Timer]\n"
        "OnBootSec=2min\n"
        f"OnUnitActiveSec={interval}min\n"
        "AccuracySec=30s\n"
        "Persistent=true\n"
    )


def write_poller_override(interval_min: int, systemd_dir_path: Path | str | None = None) -> Path:
    path = poller_override_path(systemd_dir_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(poller_override_text(interval_min), encoding="utf-8")
    os.replace(tmp, path)
    return path


def _default_runner(cmd: list[str], timeout: int = 30):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def apply_poller_timer(
    session: Any = None,
    *,
    runner: Callable[..., Any] | None = None,
    systemd_dir_path: Path | str | None = None,
) -> tuple[bool, str]:
    """Escribe el drop-in del timer con el intervalo efectivo y lo aplica con systemctl."""
    interval = int(effective_settings(session)["cloudflare.poll_interval_min"])
    try:
        write_poller_override(interval, systemd_dir_path)
    except OSError as exc:
        return False, f"no se pudo escribir el override del timer: {exc}"
    run = runner or _default_runner
    for cmd in (["systemctl", "daemon-reload"], ["systemctl", "restart", "siem-poller.timer"]):
        try:
            res = run(cmd, timeout=30)
        except Exception as exc:  # noqa: BLE001
            return False, f"{' '.join(cmd)}: {exc}"
        if int(getattr(res, "returncode", 1)) != 0:
            detail = ((getattr(res, "stderr", "") or "") + " " + (getattr(res, "stdout", "") or "")).strip()
            return False, f"{' '.join(cmd)}: {detail[:200] or 'error'}"
    return True, ""


def timer_status(runner: Callable[..., Any] | None = None) -> list[dict[str, str]]:
    """Estado de los timers siem-*.timer (lista vacía si systemd no está disponible)."""
    run = runner or _default_runner
    try:
        res = run(["systemctl", "list-timers", "siem-*.timer", "--all", "--no-pager", "--output=json"], timeout=5)
    except Exception:  # noqa: BLE001
        return []
    if int(getattr(res, "returncode", 1)) != 0:
        return []
    try:
        data = json.loads(getattr(res, "stdout", "") or "[]")
    except ValueError:
        return []
    out: list[dict[str, str]] = []
    for row in data if isinstance(data, list) else []:
        if not isinstance(row, dict):
            continue
        out.append({
            "unit": str(row.get("unit") or ""),
            "activates": str(row.get("activates") or ""),
            "next": str(row.get("next") or ""),
            "left": str(row.get("left") or ""),
            "last": str(row.get("last") or ""),
        })
    return out
