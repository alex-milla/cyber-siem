"""Acceso a datos: SQLite (metadatos, SQLModel) y ClickHouse (eventos)."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlmodel import Session, SQLModel, create_engine, select

from app.models import Tenant, Zone
from config_loader import BASE_DIR

_ENGINES: dict[str, Engine] = {}


def sqlite_path() -> Path:
    """Ruta de la BD SQLite: $SQLITE_PATH o data/siem.db en la raíz del proyecto."""
    raw = (os.environ.get("SQLITE_PATH") or "").strip()
    path = Path(raw) if raw else BASE_DIR / "data" / "siem.db"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def get_engine(path: str | os.PathLike[str] | None = None) -> Engine:
    """Engine SQLAlchemy/SQLModel para SQLite (cacheado por ruta)."""
    db_path = Path(path) if path is not None else sqlite_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    key = str(db_path.resolve())
    engine = _ENGINES.get(key)
    if engine is not None:
        return engine

    engine = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        connect_args={"check_same_thread": False, "timeout": 30},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=30000")
            cursor.execute("PRAGMA synchronous=NORMAL")
        finally:
            cursor.close()

    _ENGINES[key] = engine
    return engine


def init_db(engine: Engine | None = None) -> None:
    """Crea todas las tablas SQLModel que no existan (idempotente)."""
    SQLModel.metadata.create_all(engine or get_engine())


def get_sqlite_session(engine: Engine | None = None) -> Session:
    """Sesión SQLModel/SQLAlchemy sobre la BD SQLite."""
    return Session(engine or get_engine())


def get_clickhouse_client(**overrides: Any) -> Any:
    """Cliente ClickHouse (HTTP) configurado desde variables de entorno.

    Variables: CH_HOST, CH_PORT (8123), CH_USER, CH_PASSWORD.
    """
    import clickhouse_connect

    params: dict[str, Any] = {
        "host": os.environ.get("CH_HOST", "127.0.0.1"),
        "port": int(os.environ.get("CH_PORT", "8123")),
        "username": os.environ.get("CH_USER", "siem"),
        "password": os.environ.get("CH_PASSWORD", ""),
        "connect_timeout": 10,
        "send_receive_timeout": 120,
        # toDate()/toStartOfDay() deben trabajar siempre en UTC, sea cual sea la tz del LXC.
        "settings": {"session_timezone": "UTC"},
    }
    params.update(overrides)
    return clickhouse_connect.get_client(**params)


def ensure_tenant(session: Session, name: str, notes: str = "") -> Tenant:
    """Devuelve el tenant con ese nombre, creándolo si no existe (sin commit)."""
    tenant = session.exec(select(Tenant).where(Tenant.name == name)).first()
    if tenant is None:
        tenant = Tenant(name=name, notes=notes)
        session.add(tenant)
        session.flush()
    return tenant


def upsert_zone(session: Session, cf_zone_id: str, domain: str, cfg: dict[str, Any]) -> int:
    """Crea o actualiza la zona y devuelve el tenant_id que le corresponde.

    El tenant se resuelve con `tenancy.zone_tenant_map[domain]` si existe; si no,
    con `tenancy.default_tenant`. No hace commit: lo controla quien llama.
    """
    tenancy = cfg.get("tenancy") or {}
    zone_map = tenancy.get("zone_tenant_map") or {}
    default_name = str(tenancy.get("default_tenant") or "default")
    tenant_name = str(zone_map.get(domain) or default_name)

    tenant = ensure_tenant(session, tenant_name)

    zone = session.get(Zone, cf_zone_id)
    if zone is None:
        zone = Zone(cf_zone_id=cf_zone_id, domain=domain, tenant_id=tenant.id, active=True)
        session.add(zone)
        session.flush()
    else:
        changed = False
        if zone.domain != domain:
            zone.domain = domain
            changed = True
        if zone.tenant_id != tenant.id:
            zone.tenant_id = tenant.id
            changed = True
        if not zone.active:
            zone.active = True
            changed = True
        if changed:
            session.add(zone)
            session.flush()
    return int(tenant.id)
