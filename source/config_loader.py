"""Carga de configuración (config/config.yaml) y secretos (.env) del proyecto.

Los secretos NUNCA van en el código ni en el YAML: se leen de variables de
entorno, que a su vez pueden venir de un fichero `.env` en la raíz del proyecto.
Las variables ya definidas en el entorno tienen prioridad sobre el `.env`.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml

# Raíz del proyecto (el directorio que contiene app/, ingest/, config/...).
BASE_DIR = Path(__file__).resolve().parent


def _parse_env_value(raw: str) -> str:
    """Interpreta el valor de una línea KEY=VALUE de un .env.

    - Quita comentarios en línea (`# ...`) solo si el valor no está entrecomillado.
    - Quita comillas envolventes simples o dobles.
    """
    value = raw.strip()
    if value[:1] in ("'", '"'):
        # Valor entrecomillado: se toma hasta la comilla de cierre (ignora comentarios).
        quote = value[0]
        end = value.find(quote, 1)
        if end != -1:
            return value[1:end]
        return value[1:].strip()
    for marker in (" #", "\t#"):
        idx = value.find(marker)
        if idx != -1:
            value = value[:idx]
    return value.strip()


def load_env(env_file: str | os.PathLike[str] | None = None) -> Path | None:
    """Carga variables desde `.env` sin sobrescribir las ya existentes.

    Devuelve la ruta leída o None si el fichero no existe.
    """
    if env_file is not None:
        path = Path(env_file)
    else:
        override = os.environ.get("SIEM_ENV_FILE")
        path = Path(override) if override else BASE_DIR / ".env"
    if not path.is_file():
        return None
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if "=" not in line:
            continue
        key, raw_value = line.split("=", 1)
        key = key.strip()
        if not key:
            continue
        os.environ.setdefault(key, _parse_env_value(raw_value))
    return path


def load_config(path: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """Carga config/config.yaml (o la ruta indicada) y el `.env` adyacente."""
    load_env()
    if path is not None:
        cfg_path = Path(path)
    else:
        override = os.environ.get("SIEM_CONFIG_PATH")
        cfg_path = Path(override) if override else BASE_DIR / "config" / "config.yaml"
    with cfg_path.open("r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh) or {}
    if not isinstance(cfg, dict):
        raise ValueError(f"Configuración inválida en {cfg_path}: se esperaba un mapeo YAML")
    return cfg
