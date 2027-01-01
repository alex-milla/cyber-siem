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


class AgentArtifact(SQLModel, table=True):
    """Resultado intermedio de un agente de campaña (extracción, OSINT...)."""

    __tablename__ = "agent_artifact"

    id: int | None = Field(default=None, primary_key=True)
    campaign_id: str = Field(foreign_key="campaign.id", index=True)
    agent_id: str = Field(index=True)
    provider: str = ""
    model: str = ""
    payload: str = "{}"  # JSON de la salida del agente (con cobertura/avisos)
    created_at: datetime


class CampaignChatMessage(SQLModel, table=True):
    """Hilo de chat de ampliación de una campaña (append-only: solo inserción)."""

    __tablename__ = "campaign_chat_message"

    id: int | None = Field(default=None, primary_key=True)
    campaign_id: str = Field(foreign_key="campaign.id", index=True)
    analysis_id: int | None = None
    role: str  # "user" | "assistant"
    author_user_id: int | None = None
    author_username: str = ""
    content: str
    provider: str = ""
    model: str = ""
    sources_json: str = "{}"  # {sources, contradicts_previous, correction_note, used_logs}
    correction_of_id: int | None = None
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


class LlmProfile(SQLModel, table=True):
    """Perfil de proveedor IA configurable desde la consola (clave cifrada AES-256-GCM)."""

    __tablename__ = "llm_profile"

    id: int | None = Field(default=None, primary_key=True)
    name: str = Field(unique=True, index=True)
    provider: str = "custom"  # openai|anthropic|azure|ollama|ollama_cloud|gemini|mistral|nvidia|meta|custom
    api_url: str = ""
    api_key_encrypted: str = ""
    api_key_env: str = ""
    model: str = ""
    max_tokens: int = 2048
    context_tokens: int = 0  # 0 = autodetectar (/props o ventana conocida)
    max_input_tokens: int = 0  # 0 = usar la ventana del modelo; tope efectivo por llamada de agente
    timeout: int = 120
    is_default: bool = False
    web_search: bool = False  # herramientas de servidor Unsloth (web_search) para este perfil
    created_at: datetime
    updated_at: datetime


class LlmTaskConfig(SQLModel, table=True):
    """Cadena de perfiles (fallback) y parámetros por tarea IA."""

    __tablename__ = "llm_task"

    task: str = Field(primary_key=True)
    chain_json: str = "[]"
    temperature: float = 0.2
    think: bool = False
    updated_at: datetime | None = None


class LlmJob(SQLModel, table=True):
    """Trabajo IA en segundo plano (cola única; progreso por partes)."""

    __tablename__ = "llm_job"

    id: int | None = Field(default=None, primary_key=True)
    kind: str  # analyze_campaign | ask
    status: str = "queued"  # queued | running | done | failed | cancelled
    phase: str = ""
    progress: int = 0
    parts_total: int = 0
    parts_done: int = 0
    target: str = ""
    params_json: str = "{}"
    result_json: str = ""
    error: str | None = None
    requested_by: int | None = None
    requested_username: str = ""
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None


class LlmLock(SQLModel, table=True):
    """Cerrojo global de IA (fila única, TTL) para no saturar la GPU."""

    __tablename__ = "llm_lock"

    id: int = Field(default=1, primary_key=True)
    owner: str = ""
    task_name: str = ""
    started_at: datetime | None = None
    expires_at: float = 0.0


class LlmCallLog(SQLModel, table=True):
    """Telemetría por llamada IA (sin secretos)."""

    __tablename__ = "llm_call_log"

    id: int | None = Field(default=None, primary_key=True)
    task: str = ""
    profile: str = ""
    provider: str = ""
    model: str = ""
    ms: int = 0
    prompt_tokens_est: int = 0
    max_tokens: int = 0
    repair_attempts: int = 0
    ok: bool = False
    error: str | None = None
    created_at: datetime


class AppSetting(SQLModel, table=True):
    """Ajuste editable desde Admin → Ajustes (override sobre config/config.yaml)."""

    __tablename__ = "app_setting"

    key: str = Field(primary_key=True)
    value: str = ""
    updated_at: datetime | None = None


class AccessLog(SQLModel, table=True):
    """Registro de accesos HTTP a la consola (Admin → Logs)."""

    __tablename__ = "access_log"

    id: int | None = Field(default=None, primary_key=True)
    created_at: datetime = Field(index=True)
    method: str = ""
    path: str = Field(default="", index=True)
    status_code: int = Field(default=0, index=True)
    duration_ms: int = 0
    user_id: int | None = None
    username: str = Field(default="", index=True)
    role: str = ""
    client_ip: str = ""
    user_agent: str = ""


class AppError(SQLModel, table=True):
    """Errores 5xx y excepciones no controladas de la aplicación."""

    __tablename__ = "app_error"

    id: int | None = Field(default=None, primary_key=True)
    created_at: datetime = Field(index=True)
    level: str = "error"
    method: str = ""
    path: str = ""
    status_code: int = 500
    username: str = ""
    client_ip: str = ""
    message: str = ""
    traceback: str = ""
    context_json: str = "{}"


class PollState(SQLModel, table=True):
    zone_id: str = Field(primary_key=True)
    last_ts: datetime  # aware UTC; hasta dónde se ingirió en la última pasada correcta


class PollRun(SQLModel, table=True):
    """Salud de una pasada de ingesta por zona (migración 8; retención 90 días)."""

    __tablename__ = "poll_run"

    id: int | None = Field(default=None, primary_key=True)
    zone_id: str = Field(index=True)
    domain: str = ""
    kind: str = "poll"  # poll | backfill
    started_at: datetime = Field(index=True)
    finished_at: datetime | None = None
    window_from: datetime | None = None
    window_to: datetime | None = None
    events_downloaded: int = 0
    events_inserted: int = 0
    events_skipped: int = 0
    truncated: bool = False
    max_sample_interval: int = 1
    lag_minutes: int = 0
    gap_detected: bool = False
    gap_from: datetime | None = None
    gap_to: datetime | None = None
    error: str | None = None
    details_json: str = "{}"  # avisos auditables (país crudo, cambios de tenant...)
