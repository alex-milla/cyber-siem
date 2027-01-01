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
  3. Tablas llm_profile, llm_task, llm_job, llm_lock, llm_call_log (config IA en BD)
  4. Tabla app_setting (ajustes editables desde Admin → Ajustes)
  5. Agentes/chat: llm_profile.web_search, tablas agent_artifact y campaign_chat_message
  6. Límites locales: llm_profile.max_input_tokens (tope de contexto por llamada de agente) y
     llm_call_log.repair_attempts (telemetría de reintentos de reparación JSON)
  7. Logs visuales en admin: tablas access_log (accesos HTTP) y app_error (5xx/excepciones)
  8. Salud de ingesta: tabla poll_run (última pasada por zona, huecos, truncamientos)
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


def _m003_llm_config(conn: Any) -> None:
    """Fase IA avanzada: perfiles IA (clave cifrada), tareas, jobs, cerrojo y telemetría."""
    conn.exec_driver_sql(
        "CREATE TABLE IF NOT EXISTS llm_profile ("
        "id INTEGER PRIMARY KEY, "
        "name VARCHAR NOT NULL, "
        "provider VARCHAR NOT NULL DEFAULT 'custom', "
        "api_url VARCHAR NOT NULL DEFAULT '', "
        "api_key_encrypted VARCHAR NOT NULL DEFAULT '', "
        "api_key_env VARCHAR NOT NULL DEFAULT '', "
        "model VARCHAR NOT NULL DEFAULT '', "
        "max_tokens INTEGER NOT NULL DEFAULT 2048, "
        "context_tokens INTEGER NOT NULL DEFAULT 0, "
        "timeout INTEGER NOT NULL DEFAULT 120, "
        "is_default BOOLEAN NOT NULL DEFAULT 0, "
        "created_at DATETIME NOT NULL, "
        "updated_at DATETIME NOT NULL)"
    )
    conn.exec_driver_sql("CREATE UNIQUE INDEX IF NOT EXISTS ix_llm_profile_name ON llm_profile (name)")
    conn.exec_driver_sql(
        "CREATE TABLE IF NOT EXISTS llm_task ("
        "task VARCHAR PRIMARY KEY, "
        "chain_json VARCHAR NOT NULL DEFAULT '[]', "
        "temperature FLOAT NOT NULL DEFAULT 0.2, "
        "think BOOLEAN NOT NULL DEFAULT 0, "
        "updated_at DATETIME)"
    )
    conn.exec_driver_sql(
        "CREATE TABLE IF NOT EXISTS llm_job ("
        "id INTEGER PRIMARY KEY, "
        "kind VARCHAR NOT NULL, "
        "status VARCHAR NOT NULL DEFAULT 'queued', "
        "phase VARCHAR NOT NULL DEFAULT '', "
        "progress INTEGER NOT NULL DEFAULT 0, "
        "parts_total INTEGER NOT NULL DEFAULT 0, "
        "parts_done INTEGER NOT NULL DEFAULT 0, "
        "target VARCHAR NOT NULL DEFAULT '', "
        "params_json VARCHAR NOT NULL DEFAULT '{}', "
        "result_json VARCHAR NOT NULL DEFAULT '', "
        "error VARCHAR, "
        "requested_by INTEGER, "
        "requested_username VARCHAR NOT NULL DEFAULT '', "
        "created_at DATETIME NOT NULL, "
        "started_at DATETIME, "
        "finished_at DATETIME)"
    )
    conn.exec_driver_sql(
        "CREATE TABLE IF NOT EXISTS llm_lock ("
        "id INTEGER PRIMARY KEY, "
        "owner VARCHAR NOT NULL DEFAULT '', "
        "task_name VARCHAR NOT NULL DEFAULT '', "
        "started_at DATETIME, "
        "expires_at FLOAT NOT NULL DEFAULT 0)"
    )
    conn.exec_driver_sql(
        "CREATE TABLE IF NOT EXISTS llm_call_log ("
        "id INTEGER PRIMARY KEY, "
        "task VARCHAR NOT NULL DEFAULT '', "
        "profile VARCHAR NOT NULL DEFAULT '', "
        "provider VARCHAR NOT NULL DEFAULT '', "
        "model VARCHAR NOT NULL DEFAULT '', "
        "ms INTEGER NOT NULL DEFAULT 0, "
        "prompt_tokens_est INTEGER NOT NULL DEFAULT 0, "
        "max_tokens INTEGER NOT NULL DEFAULT 0, "
        "ok BOOLEAN NOT NULL DEFAULT 0, "
        "error VARCHAR, "
        "created_at DATETIME NOT NULL)"
    )


def _m004_app_settings(conn: Any) -> None:
    """Ajustes editables desde la consola (overrides sobre config/config.yaml)."""
    conn.exec_driver_sql(
        "CREATE TABLE IF NOT EXISTS app_setting ("
        "key VARCHAR PRIMARY KEY, "
        "value VARCHAR NOT NULL DEFAULT '', "
        "updated_at DATETIME)"
    )


def _m005_agents_chat(conn: Any) -> None:
    """Agentes pequeños y chat de campaña: flag web_search, artefactos y mensajes append-only."""
    cols = _columns(conn, "llm_profile")
    if "web_search" not in cols:
        conn.exec_driver_sql("ALTER TABLE llm_profile ADD COLUMN web_search BOOLEAN NOT NULL DEFAULT 0")
    # Heurística de migración: activar búsqueda web en perfiles que parezcan Unsloth local.
    conn.exec_driver_sql(
        "UPDATE llm_profile SET web_search = 1 WHERE web_search = 0 AND ("
        "lower(name) LIKE '%unsloth%' OR lower(api_url) LIKE '%unsloth%' OR lower(model) LIKE '%unsloth%')"
    )
    conn.exec_driver_sql(
        "CREATE TABLE IF NOT EXISTS agent_artifact ("
        "id INTEGER PRIMARY KEY, "
        "campaign_id VARCHAR NOT NULL, "
        "agent_id VARCHAR NOT NULL, "
        "provider VARCHAR NOT NULL DEFAULT '', "
        "model VARCHAR NOT NULL DEFAULT '', "
        "payload VARCHAR NOT NULL DEFAULT '{}', "
        "created_at DATETIME NOT NULL)"
    )
    conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_agent_artifact_campaign_id ON agent_artifact (campaign_id)")
    conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_agent_artifact_agent_id ON agent_artifact (agent_id)")
    conn.exec_driver_sql(
        "CREATE TABLE IF NOT EXISTS campaign_chat_message ("
        "id INTEGER PRIMARY KEY, "
        "campaign_id VARCHAR NOT NULL, "
        "analysis_id INTEGER, "
        "role VARCHAR NOT NULL, "
        "author_user_id INTEGER, "
        "author_username VARCHAR NOT NULL DEFAULT '', "
        "content VARCHAR NOT NULL, "
        "provider VARCHAR NOT NULL DEFAULT '', "
        "model VARCHAR NOT NULL DEFAULT '', "
        "sources_json VARCHAR NOT NULL DEFAULT '{}', "
        "correction_of_id INTEGER, "
        "created_at DATETIME NOT NULL)"
    )
    conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_campaign_chat_message_campaign_id ON campaign_chat_message (campaign_id)")


def _table_exists(conn: Any, table: str) -> bool:
    row = conn.exec_driver_sql(
        "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).first()
    return row is not None


def _m006_profile_limits_and_telemetry(conn: Any) -> None:
    """Tope de contexto por llamada para agentes y telemetría de reparación JSON."""
    if not _table_exists(conn, "llm_profile"):
        return
    cols = _columns(conn, "llm_profile")
    if "max_input_tokens" not in cols:
        conn.exec_driver_sql(
            "ALTER TABLE llm_profile ADD COLUMN max_input_tokens INTEGER NOT NULL DEFAULT 0"
        )
    # En perfiles locales existentes, tope conservador de 8192 tokens por llamada de agente
    # (se puede cambiar desde Admin → IA / APIs; 0 = usar la ventana completa).
    conn.exec_driver_sql(
        "UPDATE llm_profile SET max_input_tokens = 8192 WHERE max_input_tokens = 0 AND ("
        "lower(provider) IN ('custom', 'ollama') OR lower(provider) LIKE '%ollama%')"
    )
    if _table_exists(conn, "llm_call_log"):
        log_cols = _columns(conn, "llm_call_log")
        if "repair_attempts" not in log_cols:
            conn.exec_driver_sql(
                "ALTER TABLE llm_call_log ADD COLUMN repair_attempts INTEGER NOT NULL DEFAULT 0"
            )


def _m007_admin_logs(conn: Any) -> None:
    """Registro visual de accesos y errores de la aplicación en Admin → Logs."""
    conn.exec_driver_sql(
        "CREATE TABLE IF NOT EXISTS access_log ("
        "id INTEGER PRIMARY KEY, "
        "created_at DATETIME NOT NULL, "
        "method VARCHAR NOT NULL DEFAULT '', "
        "path VARCHAR NOT NULL DEFAULT '', "
        "status_code INTEGER NOT NULL DEFAULT 0, "
        "duration_ms INTEGER NOT NULL DEFAULT 0, "
        "user_id INTEGER, "
        "username VARCHAR NOT NULL DEFAULT '', "
        "role VARCHAR NOT NULL DEFAULT '', "
        "client_ip VARCHAR NOT NULL DEFAULT '', "
        "user_agent VARCHAR NOT NULL DEFAULT '')"
    )
    conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_access_log_created_at ON access_log (created_at)")
    conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_access_log_status_code ON access_log (status_code)")
    conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_access_log_path ON access_log (path)")
    conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_access_log_username ON access_log (username)")
    conn.exec_driver_sql(
        "CREATE TABLE IF NOT EXISTS app_error ("
        "id INTEGER PRIMARY KEY, "
        "created_at DATETIME NOT NULL, "
        "level VARCHAR NOT NULL DEFAULT 'error', "
        "method VARCHAR NOT NULL DEFAULT '', "
        "path VARCHAR NOT NULL DEFAULT '', "
        "status_code INTEGER NOT NULL DEFAULT 500, "
        "username VARCHAR NOT NULL DEFAULT '', "
        "client_ip VARCHAR NOT NULL DEFAULT '', "
        "message VARCHAR NOT NULL DEFAULT '', "
        "traceback VARCHAR NOT NULL DEFAULT '', "
        "context_json VARCHAR NOT NULL DEFAULT '{}')"
    )
    conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_app_error_created_at ON app_error (created_at)")


def _m008_poll_run(conn: Any) -> None:
    """Salud de ingesta v2: última pasada por zona (sin tocar PollState ni zonas)."""
    conn.exec_driver_sql(
        "CREATE TABLE IF NOT EXISTS poll_run ("
        "id INTEGER PRIMARY KEY, "
        "zone_id VARCHAR NOT NULL DEFAULT '', "
        "domain VARCHAR NOT NULL DEFAULT '', "
        "kind VARCHAR NOT NULL DEFAULT 'poll', "
        "started_at DATETIME NOT NULL, "
        "finished_at DATETIME, "
        "window_from DATETIME, "
        "window_to DATETIME, "
        "events_downloaded INTEGER NOT NULL DEFAULT 0, "
        "events_inserted INTEGER NOT NULL DEFAULT 0, "
        "events_skipped INTEGER NOT NULL DEFAULT 0, "
        "truncated BOOLEAN NOT NULL DEFAULT 0, "
        "max_sample_interval INTEGER NOT NULL DEFAULT 1, "
        "lag_minutes INTEGER NOT NULL DEFAULT 0, "
        "gap_detected BOOLEAN NOT NULL DEFAULT 0, "
        "gap_from DATETIME, "
        "gap_to DATETIME, "
        "error VARCHAR, "
        "details_json VARCHAR NOT NULL DEFAULT '{}')"
    )
    conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_poll_run_zone_id ON poll_run (zone_id)")
    conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_poll_run_started_at ON poll_run (started_at)")


# (número, función). Números consecutivos empezando en 1.
MIGRATIONS: list[tuple[int, Migration]] = [
    (1, _m001_campaign_detection),
    (2, _m002_ai_tasks),
    (3, _m003_llm_config),
    (4, _m004_app_settings),
    (5, _m005_agents_chat),
    (6, _m006_profile_limits_and_telemetry),
    (7, _m007_admin_logs),
    (8, _m008_poll_run),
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
