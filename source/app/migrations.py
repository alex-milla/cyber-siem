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

Historial:
  1. Campaign: rule_id, rule_name, selector, dedupe_key (+ índice único), created_at
  2. Campaign: triage_priority, triage_one_liner, triaged_at; tabla aiquery
"""
from __future__ import annotations

import sys
from typing import Any, Callable

from sqlalchemy.engine import Engine

from app.db import get_engine, init_db

Migration = Callable[[object], None]

def _columns(conn: Any, table: str) -> set[str]:
    return {str(row[1]) for row in conn.exec_driver_sql(f"PRAGMA table_info({table})").fetchall()}


def _m001_campaign_detection(conn: Any) -> None:
    """Fase 3: columnas de detección en `campaign` + índice único de dedupe.

    Idempotente: en una BD nueva `create_all` ya crea las columnas; solo se
    añaden las que falten (ALTER TABLE ADD COLUMN no admite UNIQUE en SQLite).
    """
    existing = _columns(conn, "campaign")
    wanted = {
        "rule_id": "TEXT",
        "rule_name": "TEXT",
        "selector": "TEXT",
        "dedupe_key": "TEXT",
        "created_at": "DATETIME",
    }
    for column, sql_type in wanted.items():
        if column not in existing:
            conn.exec_driver_sql(f"ALTER TABLE campaign ADD COLUMN {column} {sql_type}")
    conn.exec_driver_sql(
        "CREATE UNIQUE INDEX IF NOT EXISTS ix_campaign_dedupe_key ON campaign (dedupe_key)"
    )


def _m002_ai_tasks(conn: Any) -> None:
    """IA (consulta ad-hoc + triaje): tabla `aiquery` y columnas de triaje en `campaign`.

    Idempotente: en una BD nueva `create_all` ya crea tabla y columnas.
    """
    existing = _columns(conn, "campaign")
    for column in ("triage_priority", "triage_one_liner", "triaged_at"):
        if column not in existing:
            sql_type = "INTEGER" if column == "triage_priority" else ("DATETIME" if column == "triaged_at" else "TEXT")
            conn.exec_driver_sql(f"ALTER TABLE campaign ADD COLUMN {column} {sql_type}")
    conn.exec_driver_sql(
        "CREATE TABLE IF NOT EXISTS aiquery ("
        "id INTEGER PRIMARY KEY, "
        "user_id INTEGER NOT NULL, "
        "username VARCHAR NOT NULL DEFAULT '', "
        "question VARCHAR NOT NULL, "
        "answer VARCHAR NOT NULL, "
        "provider VARCHAR NOT NULL DEFAULT '', "
        "model VARCHAR NOT NULL DEFAULT '', "
        "created_at DATETIME NOT NULL)"
    )
    conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_aiquery_user_id ON aiquery (user_id)")


# (número, función). Números consecutivos empezando en 1.
MIGRATIONS: list[tuple[int, Migration]] = [
    (1, _m001_campaign_detection),
    (2, _m002_ai_tasks),
]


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
