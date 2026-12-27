"""Copia de seguridad diaria de la BD SQLite (usuarios, tenants, campañas, IoCs...).

Uso: `python -m app.backup [--keep N]` (lo ejecuta `siem-backup.service` +
`siem-backup.timer` cada día a las 03:30).

- Destino: `data/backups/db/siem-YYYYMMDD-HHMMSS.db` (o `SQLITE_BACKUP_DIR`).
- Copia consistente con WAL mediante la API de backup de sqlite3.
- Verifica `PRAGMA integrity_check` sobre la copia antes de publicarla (escritura
  atómica con fichero temporal + rename; permisos 600, directorio 700).
- Retención: `SQLITE_BACKUP_KEEP` (14 por defecto) copias más recientes.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sqlite3
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from app.db import sqlite_path
from app.timeutils import ensure_utc, iso_z, utcnow
from config_loader import BASE_DIR

logger = logging.getLogger("siem.backup")

DEFAULT_KEEP = 14
BACKUP_RE = re.compile(r"^siem-\d{8}-\d{6}(?:-\d+)?\.db$")


def backup_dir() -> Path:
    override = (os.environ.get("SQLITE_BACKUP_DIR") or "").strip()
    return Path(override) if override else BASE_DIR / "data" / "backups" / "db"


def _keep_from_env(keep: int | None) -> int:
    if keep is not None:
        return max(1, int(keep))
    try:
        return max(1, int((os.environ.get("SQLITE_BACKUP_KEEP") or "").strip() or DEFAULT_KEEP))
    except ValueError:
        return DEFAULT_KEEP


def list_backups(out_dir: Path | str | None = None) -> list[Path]:
    """Copias diarias existentes, de la más reciente a la más antigua."""
    out = Path(out_dir) if out_dir is not None else backup_dir()
    if not out.is_dir():
        return []
    files = [p for p in out.iterdir() if p.is_file() and BACKUP_RE.match(p.name)]
    files.sort(key=lambda p: p.name, reverse=True)
    return files


def prune_backups(out_dir: Path | str | None, keep: int, protect: str | None = None) -> list[str]:
    """Borra las copias más antiguas dejando `keep` (nunca borra `protect`)."""
    out = Path(out_dir) if out_dir is not None else backup_dir()
    removed: list[str] = []
    kept = 0
    for path in list_backups(out):
        if path.name == protect:
            kept += 1
            continue
        if kept < keep:
            kept += 1
            continue
        try:
            path.unlink()
            removed.append(path.name)
        except OSError:
            pass
    return removed


def create_backup(
    db_path: Path | str | None = None,
    out_dir: Path | str | None = None,
    *,
    now: datetime | None = None,
    keep: int | None = None,
) -> dict[str, Any]:
    """Crea una copia verificada de la BD SQLite. Devuelve metadatos de la copia."""
    src = Path(db_path) if db_path is not None else sqlite_path()
    if not src.is_file():
        raise FileNotFoundError(f"No existe la BD SQLite: {src}")
    out = Path(out_dir) if out_dir is not None else backup_dir()
    out.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(out, 0o700)
    except OSError:
        pass

    moment = ensure_utc(now or utcnow())
    stamp = f"siem-{moment:%Y%m%d-%H%M%S}"
    name = f"{stamp}.db"
    suffix = 2
    while (out / name).exists():
        name = f"{stamp}-{suffix}.db"
        suffix += 1
    final = out / name
    tmp = out / f"{name}.tmp"
    try:
        src_conn = sqlite3.connect(str(src), timeout=30)
        try:
            dst_conn = sqlite3.connect(str(tmp), timeout=30)
            try:
                with dst_conn:
                    src_conn.backup(dst_conn)
                check = dst_conn.execute("PRAGMA integrity_check").fetchone()
                ok = bool(check and str(check[0]).lower() == "ok")
                tables = dst_conn.execute(
                    "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchone()[0]
            finally:
                dst_conn.close()
        finally:
            src_conn.close()
        if not ok:
            raise RuntimeError("PRAGMA integrity_check de la copia ha fallado")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, final)
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise

    removed = prune_backups(out, _keep_from_env(keep), protect=final.name)
    size = final.stat().st_size
    logger.info(
        "copia SQLite creada: %s (%d bytes, %d tablas, integridad OK); antiguas eliminadas: %s",
        final, size, int(tables), ", ".join(removed) or "ninguna",
    )
    return {
        "path": str(final),
        "name": final.name,
        "bytes": size,
        "tables": int(tables),
        "created_at": iso_z(moment),
        "removed": removed,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Copia de seguridad diaria de la BD SQLite de SIEM-LXC")
    parser.add_argument("--keep", type=int, default=None, help=f"Copias a conservar (por defecto {DEFAULT_KEEP} o SQLITE_BACKUP_KEEP)")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    from config_loader import load_env

    load_env()
    try:
        result = create_backup(keep=args.keep)
    except Exception as exc:  # noqa: BLE001
        logger.error("No se pudo crear la copia de seguridad: %s: %s", type(exc).__name__, exc)
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
