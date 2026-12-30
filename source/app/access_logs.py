"""Registro de accesos HTTP y errores de la aplicación (Admin → Logs).

Las escrituras son *best-effort*: nunca deben romper ni bloquear una petición.
Retención: 30 días / 50.000 filas para accesos; 90 días para errores.
"""
from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, text

from app.timeutils import utcnow

logger = logging.getLogger("siem.access_logs")

EXCLUDED_PATHS = {"/healthz"}
EXCLUDED_PREFIXES = ("/static/",)
ACCESS_RETENTION_DAYS = 30
ACCESS_MAX_ROWS = 50_000
ERROR_RETENTION_DAYS = 90
_PRUNE_INTERVAL_SECONDS = 300.0
_last_prune = 0.0


def should_log_request(path: str) -> bool:
    """Excluye estáticos y healthz del registro de accesos."""
    p = str(path or "")
    if not p:
        return False
    if p in EXCLUDED_PATHS:
        return False
    return not p.startswith(EXCLUDED_PREFIXES)


def request_client_ip(request: Any) -> str:
    """IP del cliente; solo usa X-Forwarded-For si TRUST_PROXY está activado."""
    trust = (os.environ.get("TRUST_PROXY") or "").strip().lower() in ("1", "true", "yes", "on")
    if trust:
        forwarded = (request.headers.get("x-forwarded-for") or "").strip()
        if forwarded:
            return forwarded.split(",")[0].strip()[:64]
    client = getattr(request, "client", None)
    return str(getattr(client, "host", "") or "")[:64]


def _user_from_state(request: Any) -> tuple[int | None, str, str]:
    state = getattr(request, "state", None)
    if state is None:
        return None, "", ""
    try:
        uid = getattr(state, "user_id", None)
        return (int(uid) if uid is not None else None,
                str(getattr(state, "username", "") or "")[:80],
                str(getattr(state, "role", "") or "")[:20])
    except Exception:  # noqa: BLE001
        return None, "", ""


def record_access(
    request: Any,
    *,
    status_code: int,
    duration_ms: int,
    session: Any = None,
) -> None:
    """Guarda una fila en `access_log` (ignora cualquier error)."""
    try:
        path = str(getattr(getattr(request, "url", None), "path", "") or "")[:500]
        if not should_log_request(path):
            return
        from app.db import get_sqlite_session
        from app.models import AccessLog

        own = session is None
        if own:
            session = get_sqlite_session()
        try:
            uid, username, role = _user_from_state(request)
            ua = str(request.headers.get("user-agent") or "")[:300]
            session.add(AccessLog(
                created_at=utcnow(),
                method=str(getattr(request, "method", "") or "")[:10],
                path=path,
                status_code=int(status_code or 0),
                duration_ms=max(0, int(duration_ms or 0)),
                user_id=uid,
                username=username,
                role=role,
                client_ip=request_client_ip(request),
                user_agent=ua,
            ))
            session.commit()
            if own:
                maybe_prune(session)
        finally:
            if own:
                try:
                    session.close()
                except Exception:  # noqa: BLE001
                    pass
    except Exception as exc:  # noqa: BLE001 - nunca rompe la petición
        logger.debug("no se pudo registrar acceso: %s", exc)


def record_app_error(
    request: Any,
    *,
    status_code: int = 500,
    message: str = "",
    traceback_text: str = "",
    level: str = "error",
    context: dict[str, Any] | None = None,
    session: Any = None,
) -> None:
    """Guarda un error 5xx/excepción en `app_error` (ignora cualquier error)."""
    try:
        from app.db import get_sqlite_session
        from app.models import AppError
        import json as _json

        own = session is None
        if own:
            session = get_sqlite_session()
        try:
            _, username, _role = _user_from_state(request)
            path = str(getattr(getattr(request, "url", None), "path", "") or "")[:500]
            session.add(AppError(
                created_at=utcnow(),
                level=str(level or "error")[:20],
                method=str(getattr(request, "method", "") or "")[:10],
                path=path,
                status_code=int(status_code or 500),
                username=username,
                client_ip=request_client_ip(request),
                message=str(message or "")[:2000],
                traceback=str(traceback_text or "")[:8000],
                context_json=_json.dumps(context or {}, ensure_ascii=False)[:2000],
            ))
            session.commit()
            if own:
                maybe_prune(session)
        finally:
            if own:
                try:
                    session.close()
                except Exception:  # noqa: BLE001
                    pass
    except Exception as exc:  # noqa: BLE001
        logger.debug("no se pudo registrar error de aplicación: %s", exc)


def prune_old_logs(session: Any = None, *, now: datetime | None = None) -> dict[str, int]:
    """Elimina accesos antiguos (>30 días / >50k filas) y errores (>90 días)."""
    from app.db import get_sqlite_session
    from app.models import AccessLog, AppError

    own = session is None
    if own:
        session = get_sqlite_session()
    try:
        moment = now or utcnow()
        cutoff_access = moment - timedelta(days=ACCESS_RETENTION_DAYS)
        cutoff_error = moment - timedelta(days=ERROR_RETENTION_DAYS)
        r1 = session.execute(delete(AccessLog).where(AccessLog.created_at < cutoff_access))
        r2 = session.execute(delete(AppError).where(AppError.created_at < cutoff_error))
        # Máximo de filas de accesos: conservar las más recientes
        try:
            session.execute(
                text("DELETE FROM access_log WHERE id NOT IN "
                     "(SELECT id FROM access_log ORDER BY id DESC LIMIT :lim)"),
                {"lim": int(ACCESS_MAX_ROWS)},
            )
        except Exception:  # noqa: BLE001
            pass
        session.commit()
        return {
            "access_deleted": int(getattr(r1, "rowcount", 0) or 0),
            "errors_deleted": int(getattr(r2, "rowcount", 0) or 0),
        }
    except Exception as exc:  # noqa: BLE001
        try:
            session.rollback()
        except Exception:  # noqa: BLE001
            pass
        logger.debug("no se pudieron podar logs: %s", exc)
        return {"access_deleted": 0, "errors_deleted": 0}
    finally:
        if own:
            try:
                session.close()
            except Exception:  # noqa: BLE001
                pass


def maybe_prune(session: Any = None) -> None:
    """Poda los logs como mucho una vez cada 5 minutos."""
    global _last_prune
    now = time.monotonic()
    if now - _last_prune < _PRUNE_INTERVAL_SECONDS:
        return
    _last_prune = now
    prune_old_logs(session)
