"""Dependencias FastAPI compartidas: sesión SQLite y cliente ClickHouse."""
from __future__ import annotations

from typing import Any, Iterator

from sqlmodel import Session

from app.db import get_clickhouse_client, get_sqlite_session


def get_db() -> Iterator[Session]:
    """Sesión SQLModel por petición (se cierra al terminar)."""
    session = get_sqlite_session()
    try:
        yield session
    finally:
        session.close()


def get_ch() -> Iterator[Any]:
    """Cliente ClickHouse por petición. Si no se puede conectar devuelve None
    para que las vistas muestren un aviso en vez de romper la página."""
    client = None
    try:
        client = get_clickhouse_client()
    except Exception:
        yield None
        return
    try:
        yield client
    finally:
        close = getattr(client, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass
