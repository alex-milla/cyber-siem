"""Migraciones mínimas de SQLite basadas en `PRAGMA user_version`.

`SQLModel.metadata.create_all()` crea tablas nuevas, pero NO añade columnas a
tablas existentes. Cuando una versión futura cambie el esquema, añade aquí una
función de migración con el siguiente número:

    def _m001_add_campaign_notes(conn):  # pragma: no cover - ejemplo
        conn.execute("ALTER TABLE campaign ADD COLUMN notes TEXT DEFAULT ''")

    MIGRATIONS = [(1, _m001_add_campaign_notes)]

Se ejecutan en orden, cada una dentro de una transacción, y actualizan
`PRAGMA user_version`. Ejecutar como script (`python -m app.migrations`) las
aplica sobre la BD configurada (SQLITE_PATH o data/siem.db).
"""
from __future__ import annotations

import sys
from typing import Callable

from sqlalchemy.engine import Engine

from app.db import get_engine, init_db

Migration = Callable[[object], None]

# (número, función). Números consecutivos empezando en 1. Vacío = esquema inicial.
MIGRATIONS: list[tuple[int, Migration]] = []


def schema_version(engine: Engine) -> int:
    """Versión de esquema actual de la BD (PRAGMA user_version)."""
    with engine.connect() as conn:
        return int(conn.exec_driver_sql("PRAGMA user_version").scalar() or 0)


def apply_migrations(
    engine: Engine | None = None,
    migrations: list[tuple[int, Migration]] | None = None,
) -> list[int]:
    """Aplica las migraciones pendientes. Devuelve la lista de números aplicados."""
    engine = engine or get_engine()
    items = list(MIGRATIONS if migrations is None else migrations)
    items.sort(key=lambda item: item[0])
    applied: list[int] = []
    current = schema_version(engine)
    for number, func in items:
        if number <= current:
            continue
        with engine.begin() as conn:
            func(conn)
            conn.exec_driver_sql(f"PRAGMA user_version = {int(number)}")
        applied.append(number)
        current = number
    return applied


def ensure_schema(engine: Engine | None = None) -> list[int]:
    """Crea tablas que falten (idempotente) y aplica migraciones pendientes."""
    engine = engine or get_engine()
    init_db(engine)
    return apply_migrations(engine)


def main() -> int:
    engine = get_engine()
    applied = ensure_schema(engine)
    if applied:
        print("Migraciones aplicadas:", ", ".join(str(n) for n in applied))
    else:
        print(f"Esquema al día (user_version={schema_version(engine)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
