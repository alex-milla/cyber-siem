"""Ocupación de disco del LXC para la consola (solo administradores).

Recoge, con coste bajo y caché de 30 s:
  * uso del sistema de ficheros donde vive la aplicación (`shutil.disk_usage`),
  * tamaño de la BD SQLite (siem.db + WAL/SHM),
  * tamaño y filas de las tablas de ClickHouse del SIEM (`system.parts`),
  * logs (journal de systemd y log de ClickHouse),
  * tamaño del directorio de la aplicación.

La ruta base se puede sustituir con la variable de entorno SIEM_SYSINFO_BASE_DIR
(útil en tests); por defecto es la raíz del proyecto (/opt/siem en el LXC).
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from app.db import sqlite_path
from app.timeutils import utcnow
from config_loader import BASE_DIR

CACHE_TTL_SECONDS = 30
_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}

CH_PARTS_SQL = """
SELECT table,
       sum(bytes_on_disk) AS bytes,
       sum(rows) AS rows,
       count() AS parts
FROM system.parts
WHERE database = 'siem' AND active
GROUP BY table
ORDER BY bytes DESC
"""

_JOURNAL_RE = re.compile(r"take up ([0-9.]+)\s*([KMGTP]?)i?B?", re.IGNORECASE)
_UNITS = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4, "P": 1024**5}


def _base_dir() -> Path:
    override = (os.environ.get("SIEM_SYSINFO_BASE_DIR") or "").strip()
    return Path(override) if override else BASE_DIR


def dir_size(path: Path, *, skip: set[Path] | None = None) -> int:
    """Tamaño en bytes de un directorio (sin seguir enlaces; ignora errores de permisos)."""
    skip_resolved = {p.resolve() for p in (skip or set())}
    total = 0
    if not path.exists():
        return 0
    for root, dirs, files in os.walk(path, followlinks=False):
        root_path = Path(root)
        dirs[:] = [
            d for d in dirs
            if not (root_path / d).is_symlink() and (root_path / d).resolve() not in skip_resolved
        ]
        for name in files:
            fp = root_path / name
            try:
                if fp.is_symlink():
                    continue
                total += fp.stat().st_size
            except OSError:
                continue
    return total


def _file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _journal_usage() -> dict[str, Any]:
    """Uso del journal de systemd (`journalctl --disk-usage`); None si no está disponible."""
    try:
        proc = subprocess.run(
            ["journalctl", "--disk-usage"],
            capture_output=True,
            text=True,
            timeout=3,
            env={**os.environ, "LC_ALL": "C"},
            check=False,
        )
        text = (proc.stdout or proc.stderr or "").strip()
    except (OSError, subprocess.SubprocessError):
        return {"bytes": None, "text": "no disponible"}
    match = _JOURNAL_RE.search(text)
    size: int | None = None
    if match:
        try:
            size = int(float(match.group(1)) * _UNITS[match.group(2).upper()])
        except (KeyError, ValueError):
            size = None
    return {"bytes": size, "text": text.splitlines()[0] if text else "no disponible"}


def _clickhouse_usage(ch: Any) -> dict[str, Any]:
    if ch is None:
        return {"available": False, "tables": [], "total_bytes": None}
    try:
        rows = ch.query(CH_PARTS_SQL).result_rows or []
    except Exception:
        return {"available": False, "tables": [], "total_bytes": None}
    tables = [
        {
            "table": str(row[0]),
            "bytes": int(row[1] or 0),
            "rows": int(row[2] or 0),
            "parts": int(row[3] or 0),
        }
        for row in rows
    ]
    return {"available": True, "tables": tables, "total_bytes": sum(t["bytes"] for t in tables)}


def clear_cache() -> None:
    _CACHE.clear()


def collect_disk_info(ch: Any = None, *, base_dir: Path | None = None, use_cache: bool = True) -> dict[str, Any]:
    """Devuelve el desglose de ocupación de disco (ver docstring del módulo)."""
    base = Path(base_dir) if base_dir is not None else _base_dir()
    cache_key = str(base.resolve())
    now = time.monotonic()
    if use_cache:
        cached = _CACHE.get(cache_key)
        if cached is not None and now - cached[0] < CACHE_TTL_SECONDS:
            return cached[1]

    usage = shutil.disk_usage(base)
    percent = round(usage.used / usage.total * 100, 1) if usage.total else 0.0
    level = "crit" if percent >= 90 else ("warn" if percent >= 80 else "ok")

    db_path = sqlite_path()
    db_files = []
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(db_path) + suffix)
        if suffix == "" or p.exists():
            db_files.append({"name": p.name, "bytes": _file_size(p)})
    sqlite_total = sum(f["bytes"] for f in db_files)

    # Tamaño de la app: todo el directorio menos la carpeta de datos (ya contada como SQLite).
    data_dir = db_path.parent
    skip = {data_dir} if data_dir.resolve().is_relative_to(base.resolve()) else set()
    app_bytes = dir_size(base, skip=skip) if base.exists() else 0

    info: dict[str, Any] = {
        "generated_at": utcnow(),
        "fs": {
            "path": str(base),
            "total": usage.total,
            "used": usage.used,
            "free": usage.free,
            "percent": percent,
            "level": level,
        },
        "sqlite": {"files": db_files, "total": sqlite_total},
        "clickhouse": _clickhouse_usage(ch),
        "logs": {
            "journal": _journal_usage(),
            "clickhouse": dir_size(Path("/var/log/clickhouse-server")),
        },
        "app": {"bytes": app_bytes},
    }
    if use_cache:
        _CACHE[cache_key] = (now, info)
    return info
