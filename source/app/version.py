"""Versión de la aplicación (fichero VERSION en la raíz del proyecto)."""
from __future__ import annotations

import re
from pathlib import Path

from config_loader import BASE_DIR

TAG_RE = re.compile(r"^v?[0-9]+(\.[0-9]+)*$")


def current_version(base_dir: Path | None = None) -> str:
    """Devuelve la versión instalada, p. ej. '0.0.0.3' (o 'desconocida')."""
    path = (Path(base_dir) if base_dir is not None else BASE_DIR) / "VERSION"
    try:
        value = path.read_text(encoding="utf-8").strip()
    except OSError:
        return "desconocida"
    return normalize_version(value) or value or "desconocida"


def normalize_version(value: str | None) -> str:
    """'v0.0.0.3' -> '0.0.0.3'. Devuelve '' si no parece una versión numérica."""
    raw = (value or "").strip()
    if raw[:1] in ("v", "V"):
        raw = raw[1:]
    return raw if TAG_RE.match(raw) else ""


def version_tag(version: str) -> str:
    """'0.0.0.3' -> 'v0.0.0.3'."""
    version = normalize_version(version) or version
    return version if version.startswith("v") else f"v{version}"


def version_key(value: str | None) -> tuple[int, ...]:
    """Clave comparable: '0.0.0.10' > '0.0.0.9'. Ignora sufijos no numéricos."""
    normalized = normalize_version(value)
    if not normalized:
        return ()
    return tuple(int(part) for part in normalized.split("."))


def is_newer(candidate: str | None, current: str | None) -> bool:
    """True si `candidate` es una versión estrictamente más nueva que `current`."""
    cand = version_key(candidate)
    cur = version_key(current)
    if not cand:
        return False
    # Rellena con ceros para comparar 0.0.0.3 con 0.0.0.3.0
    length = max(len(cand), len(cur))
    cand = cand + (0,) * (length - len(cand))
    cur = cur + (0,) * (length - len(cur))
    return cand > cur
