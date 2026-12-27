"""Tablas SQLModel de metadatos (SQLite)."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import UniqueConstraint
from sqlmodel import Field, SQLModel


class Tenant(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    name: str = Field(unique=True, index=True)
    notes: str = ""


class Zone(SQLModel, table=True):
    cf_zone_id: str = Field(primary_key=True)
    domain: str = Field(index=True)
    tenant_id: int = Field(foreign_key="tenant.id")
    active: bool = True


class User(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    username: str = Field(unique=True, index=True)
    password_hash: str
    role: str  # "admin" | "analyst" | "client"
    tenant_id: int | None = Field(default=None, foreign_key="tenant.id")  # None solo si admin


class Campaign(SQLModel, table=True):
    id: str = Field(primary_key=True)  # ej. cmp-20261227-a3f
    zone_id: str = Field(index=True)
    started_at: datetime
    ended_at: datetime | None = None
    event_count: int
    status: str  # "new" | "analyzed" | "confirmed" | "false_positive"
    severity: str | None = None
    # Fase 3 (detección): reglas que la originaron, selector JSON para reconstruir
    # sus eventos y clave de dedupe para no duplicar campañas entre pasadas.
    rule_id: str | None = None
    rule_name: str | None = None
    selector: str | None = None  # JSON: {"version":1,"rules":[...]}
    dedupe_key: str | None = None  # índice único creado por la migración 1
    created_at: datetime | None = None
    # Fase IA (migración 2): triaje diario (prioridad 1-5 y resumen de una línea)
    triage_priority: int | None = None
    triage_one_liner: str | None = None
    triaged_at: datetime | None = None


class AiAnalysis(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    campaign_id: str = Field(foreign_key="campaign.id", index=True)
    provider: str
    model: str
    verdict: str
    confidence: float
    payload: str  # JSON completo validado
    created_at: datetime


class AiQuery(SQLModel, table=True):
    """Consulta ad-hoc en lenguaje natural respondida por la IA (historial por usuario)."""

    id: int | None = Field(default=None, primary_key=True)
    user_id: int = Field(index=True)
    username: str = ""
    question: str
    answer: str
    provider: str = ""
    model: str = ""
    created_at: datetime


class Ioc(SQLModel, table=True):
    __table_args__ = (
        UniqueConstraint("type", "value", "source", name="uq_ioc_type_value_source"),
    )

    id: int | None = Field(default=None, primary_key=True)
    type: str = Field(index=True)  # "ip" | "domain" | "user_agent" | "path_pattern" | "asn"
    value: str = Field(index=True)
    source: str  # "tweetfeed", "openphish", "artex", "manual"
    created_at: datetime


class PollState(SQLModel, table=True):
    zone_id: str = Field(primary_key=True)
    last_ts: datetime  # aware UTC; hasta dónde se ingirió en la última pasada correcta
