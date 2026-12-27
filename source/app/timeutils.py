"""Utilidades de fecha/hora.

Convención del proyecto: todos los datetimes que se manejan en Python son
*aware* en UTC. SQLModel/SQLAlchemy (>=2.1) exige datetimes aware en columnas
DateTime y SQLite los devuelve ya en UTC.
"""
from __future__ import annotations

from datetime import datetime, timezone


def utcnow() -> datetime:
    """Ahora en UTC con tzinfo."""
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime) -> datetime:
    """Devuelve el datetime como aware en UTC. Si es naive se asume que ya es UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def iso_z(dt: datetime) -> str:
    """Formato ISO-8601 UTC con sufijo Z y precisión de segundos (API Cloudflare)."""
    return ensure_utc(dt).strftime("%Y-%m-%dT%H:%M:%SZ")


def ch_param(dt: datetime) -> str:
    """Literal UTC para parámetros de consulta ClickHouse ('YYYY-MM-DD HH:MM:SS')."""
    return ensure_utc(dt).strftime("%Y-%m-%d %H:%M:%S")
