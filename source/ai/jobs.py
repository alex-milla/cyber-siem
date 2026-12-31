"""Trabajos IA en segundo plano (cola única en un hilo worker; estado en `llm_job`).

Los endpoints de la consola encolan el trabajo y devuelven el id; la página hace
polling a `GET /api/ai/jobs/{id}`. El worker ejecuta los trabajos de uno en uno
(y el cerrojo global `llm_lock` evita pelearse con los timers/CLI por la GPU).
Al arrancar se marcan como fallidos los trabajos que quedaron «running» y se
reencolan los «queued».
"""
from __future__ import annotations

import json
import logging
import queue
import threading
from typing import Any

from sqlmodel import select

from app.timeutils import iso_z, utcnow

logger = logging.getLogger("siem.ai.jobs")

_QUEUE: "queue.Queue[int]" = queue.Queue()
_WORKER: threading.Thread | None = None
_WORKER_LOCK = threading.Lock()
KINDS = ("analyze_campaign", "run_agent", "campaign_chat", "ask")


def _ensure_worker() -> None:
    global _WORKER
    with _WORKER_LOCK:
        if _WORKER is not None and _WORKER.is_alive():
            return
        _WORKER = threading.Thread(target=_worker_loop, name="siem-ai-worker", daemon=True)
        _WORKER.start()


def _worker_loop() -> None:
    # Recuperación tras reinicio: running -> failed; queued -> reencolar
    try:
        from app.db import get_sqlite_session
        from app.models import LlmJob

        with get_sqlite_session() as s:
            for job in s.exec(select(LlmJob).where(LlmJob.status == "running")).all():
                job.status = "failed"
                job.error = "Interrumpido por reinicio del servicio"
                job.finished_at = utcnow()
                job.phase = "failed"
                s.add(job)
            s.commit()
            for job in s.exec(select(LlmJob).where(LlmJob.status == "queued").order_by(LlmJob.id)).all():
                _QUEUE.put(int(job.id))
    except Exception as exc:  # noqa: BLE001
        logger.warning("worker IA: no se pudieron recuperar trabajos pendientes: %s", exc)

    while True:
        job_id = _QUEUE.get()
        try:
            run_job(job_id)
        except Exception:  # noqa: BLE001
            logger.exception("worker IA: fallo inesperado en el trabajo %s", job_id)
        finally:
            _QUEUE.task_done()


def enqueue_job(
    session: Any,
    *,
    kind: str,
    target: str = "",
    params: dict[str, Any] | None = None,
    requested_by: int | None = None,
    username: str = "",
) -> Any:
    """Crea un trabajo en estado `queued` y lo encola en el worker."""
    from app.models import LlmJob

    if kind not in KINDS:
        raise ValueError(f"Tipo de trabajo IA no válido: {kind}")
    job = LlmJob(
        kind=kind,
        status="queued",
        phase="queued",
        progress=0,
        target=str(target or "")[:200],
        params_json=json.dumps(params or {}, ensure_ascii=False),
        requested_by=requested_by,
        requested_username=str(username or "")[:80],
        created_at=utcnow(),
    )
    session.add(job)
    session.commit()
    session.refresh(job)
    _ensure_worker()
    _QUEUE.put(int(job.id))
    return job


def _open_ch() -> Any:
    try:
        from app.db import get_clickhouse_client

        return get_clickhouse_client()
    except Exception as exc:  # noqa: BLE001
        logger.warning("trabajo IA: ClickHouse no disponible: %s", exc)
        return None


def _close_ch(ch: Any) -> None:
    close = getattr(ch, "close", None)
    if callable(close):
        try:
            close()
        except Exception:  # noqa: BLE001
            pass


def _job_cancelled(job_id: int) -> bool:
    try:
        from app.db import get_sqlite_session
        from app.models import LlmJob

        with get_sqlite_session() as s:
            job = s.get(LlmJob, job_id)
            return job is None or job.status == "cancelled"
    except Exception:  # noqa: BLE001
        return False


def _pipeline_warnings(session: Any, campaign_id: str) -> dict[str, Any]:
    """Avisos/estados de los agentes intermedios del pipeline para el resultado del job."""
    from ai import agents

    warnings: list[str] = []
    ext_status = ""
    osint_status = ""
    try:
        ext = agents.latest_artifact(session, campaign_id, "extractor_indicadores")
        if ext is not None:
            ep = agents.artifact_payload(ext)
            ext_status = str(ep.get("status") or "")
            if ext_status == "error":
                warnings.append(f"Extractor: {ep.get('reason') or 'error'}")
            else:
                for item in (ep.get("warnings") or [])[:3]:
                    warnings.append(f"Extractor: {item}")
        osint = agents.latest_artifact(session, campaign_id, "osint_web")
        if osint is not None:
            op = agents.artifact_payload(osint)
            osint_status = str(op.get("status") or "")
            if osint_status != "ok":
                detail = op.get("reason") or "; ".join(op.get("limitations") or [])
                warnings.append(f"OSINT ({osint_status or 'sin estado'}): {str(detail)[:300]}")
    except Exception as exc:  # noqa: BLE001 - informativo
        logger.warning("pipeline %s: no se pudieron leer avisos de artefactos: %s", campaign_id, exc)
    return {
        "warnings": warnings[:8],
        "extractor_status": ext_status,
        "osint_status": osint_status,
    }


def _execute(kind: str, params: dict[str, Any], session: Any, job: Any, progress: Any) -> dict[str, Any]:
    def job_progress(phase: str | None = None, done: int | None = None,
                     total: int | None = None, percent: int | None = None) -> None:
        progress(phase, done, total, percent)

    if kind == "analyze_campaign":
        from ai import router as ai_router

        campaign_id = str(params.get("campaign_id") or "")
        progress("evidencia", 0, 1, 5)
        ch = _open_ch()
        try:
            analysis = ai_router.analyze_campaign(
                campaign_id, session=session, ch=ch, use_osint=bool(params.get("use_osint", True)),
                progress_cb=job_progress, should_stop=lambda: _job_cancelled(int(job.id)),
            )
        finally:
            _close_ch(ch)
        progress("guardando", 1, 1, 98)
        extra = _pipeline_warnings(session, campaign_id)
        try:
            ap = json.loads(analysis.payload or "{}")
        except (TypeError, ValueError):
            ap = {}
        if isinstance(ap, dict) and ap.get("analysis_fallback"):
            extra["analyst_fallback"] = True
            extra["warnings"] = [
                f"Analista: informe de respaldo automático — {str(ap.get('fallback_reason') or '')[:300]}"
            ] + list(extra.get("warnings") or [])
        else:
            extra["analyst_fallback"] = False
        return {
            "campaign_id": campaign_id,
            "analysis_id": analysis.id,
            "provider": analysis.provider,
            "model": analysis.model,
            "verdict": analysis.verdict,
            "confidence": analysis.confidence,
            "created_at": iso_z(analysis.created_at),
            **extra,
        }
    if kind == "run_agent":
        from ai import agents

        agent_id = str(params.get("agent_id") or "")
        campaign_id = str(params.get("campaign_id") or "")
        progress("agente", 0, 1, 5)
        ch = _open_ch()
        try:
            result = agents.run_single_agent(
                agent_id, campaign_id, session=session, ch=ch,
                instructions=str(params.get("instructions") or ""),
                progress_cb=job_progress, should_stop=lambda: _job_cancelled(int(job.id)),
            )
        finally:
            _close_ch(ch)
        progress("guardando", 1, 1, 98)
        return result
    if kind == "campaign_chat":
        from ai import agents

        campaign_id = str(params.get("campaign_id") or "")
        message_id = int(params.get("message_id") or 0)
        use_search = bool(params.get("use_search", False))
        ch = _open_ch()
        try:
            msg = agents.run_campaign_chat_reply(
                campaign_id, message_id, session=session, ch=ch, use_search=use_search,
                progress_cb=job_progress, should_stop=lambda: _job_cancelled(int(job.id)),
            )
        finally:
            _close_ch(ch)
        return {
            "campaign_id": campaign_id, "message_id": msg.id, "role": msg.role,
            "provider": msg.provider, "model": msg.model, "created_at": iso_z(msg.created_at),
        }
    if kind == "ask":
        from types import SimpleNamespace

        from ai import router as ai_router
        from app.models import User

        question = str(params.get("question") or "")
        zone_ids = [str(z) for z in (params.get("zone_ids") or [])]
        user_id = params.get("user_id")
        user = session.get(User, int(user_id)) if user_id is not None else None
        if user is None:
            user = SimpleNamespace(id=int(user_id or 0), username=str(params.get("username") or ""))

        def job_progress(done: int, total: int, phase: str) -> None:
            pct = int(10 + 85 * (done / max(1, total)))
            progress(phase or "partes", done, total, pct)

        ch = _open_ch()
        try:
            query = ai_router.ask_question(
                question, user=user, session=session, ch=ch, zone_ids=zone_ids,
                on_progress=job_progress, should_stop=lambda: _job_cancelled(int(job.id)),
            )
        finally:
            _close_ch(ch)
        return {
            "query_id": query.id, "question": query.question, "answer": query.answer,
            "provider": query.provider, "model": query.model, "created_at": iso_z(query.created_at),
        }
    raise RuntimeError(f"Tipo de trabajo IA desconocido: {kind}")


def run_job(job_id: int) -> None:
    """Ejecuta un trabajo (lo llama el worker; también útil en tests)."""
    from app.db import get_sqlite_session
    from app.models import LlmJob

    with get_sqlite_session() as session:
        job = session.get(LlmJob, job_id)
        if job is None or job.status != "queued":
            return
        job.status = "running"
        job.phase = "start"
        job.progress = 5
        job.started_at = utcnow()
        session.add(job)
        session.commit()
        try:
            params = json.loads(job.params_json or "{}")
        except ValueError:
            params = {}

        def progress(phase: str | None = None, done: int | None = None, total: int | None = None, percent: int | None = None) -> None:
            try:
                current = session.get(LlmJob, job_id)
                if current is None:
                    return
                if phase:
                    current.phase = str(phase)[:60]
                if total is not None:
                    current.parts_total = int(total)
                if done is not None:
                    current.parts_done = int(done)
                if percent is not None:
                    current.progress = max(0, min(100, int(percent)))
                session.add(current)
                session.commit()
            except Exception:  # noqa: BLE001
                try:
                    session.rollback()
                except Exception:
                    pass

        try:
            result = _execute(job.kind, params, session, job, progress)
            current = session.get(LlmJob, job_id)
            if current is None:
                return
            if current.status == "cancelled":
                current.finished_at = utcnow()
                session.add(current)
                session.commit()
                return
            current.status = "done"
            current.progress = 100
            current.phase = "done"
            current.result_json = json.dumps(result, ensure_ascii=False)
            current.error = None
            current.finished_at = utcnow()
            session.add(current)
            session.commit()
        except Exception as exc:  # noqa: BLE001
            logger.warning("trabajo IA %s falló: %s: %s", job_id, type(exc).__name__, exc)
            try:
                session.rollback()
            except Exception:
                pass
            current = session.get(LlmJob, job_id)
            if current is None:
                return
            current.status = "cancelled" if "cancelado" in str(exc).lower() else "failed"
            current.phase = current.status
            current.error = f"{type(exc).__name__}: {exc}"[:1000]
            current.finished_at = utcnow()
            session.add(current)
            session.commit()


def cancel_job(session: Any, job: Any) -> bool:
    """Cancela un trabajo en cola (los que ya están en ejecución terminan su llamada en curso)."""
    if job is None:
        return False
    if job.status == "queued":
        job.status = "cancelled"
        job.phase = "cancelled"
        job.finished_at = utcnow()
        session.add(job)
        session.commit()
        return True
    return False
