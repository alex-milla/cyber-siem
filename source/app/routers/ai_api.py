"""API JSON de la capa IA (proxy autenticado a `ai.router`).

POST /api/ai/campaigns/{campaign_id}/analyze
  - Solo admin/analyst y campañas dentro de su ámbito (mismo aislamiento multi-tenant).
  - Encola un trabajo en segundo plano (`202` con `job_id` y `poll_url`); el
    resultado se consulta en `GET /api/ai/jobs/{id}` (AiAnalysis guardado).
POST /api/ai/ask  {"question": "..."}
  - Consulta ad-hoc en lenguaje natural (cualquier rol autenticado, solo datos
    de su ámbito); encola un trabajo (`202`) y guarda la pregunta/respuesta en
    el historial del usuario al terminar.
POST /api/ai/campaigns/{campaign_id}/agents/{agent_id}
  - Encola un agente pequeño concreto (extractor_indicadores, osint_web, analista_campana).
POST /api/ai/campaigns/{campaign_id}/chat  {"question": "...", "use_search": false}
  - Añade una pregunta al chat append-only de la campaña y encola la respuesta.
GET /api/ai/jobs/{job_id}            estado/progreso/resultado del trabajo
POST /api/ai/jobs/{job_id}/cancel    cancela si aún está en cola
"""
from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlmodel import Session

from app.auth import current_user, require_role
from app.deps import get_ch, get_db
from app.models import Campaign, CampaignChatMessage, LlmJob, User
from app.scope import Scope, resolve_scope
from app.timeutils import iso_z, utcnow

logger = logging.getLogger("siem.web")

router = APIRouter()


class AskBody(BaseModel):
    question: str = ""


class ChatBody(BaseModel):
    question: str = ""
    use_search: bool = False


def _int_or_none(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _scope_from_request(request: Request, session: Session, user: User) -> Scope:
    tenant = _int_or_none(request.query_params.get("tenant"))
    zone = (request.query_params.get("zone") or "").strip() or None
    return resolve_scope(session, user, tenant, zone)


@router.post("/ai/ask")
def ai_ask(
    request: Request,
    body: AskBody,
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
    ch: Any = Depends(get_ch),
):
    """Consulta ad-hoc en lenguaje natural sobre el ámbito del usuario."""
    from ai import router as ai_router

    scope = _scope_from_request(request, session, user)
    if not scope.zone_ids:
        raise HTTPException(status_code=400, detail="No hay dominios visibles en tu ámbito")
    if ch is None:
        raise HTTPException(status_code=503, detail="ClickHouse no disponible")
    try:
        question = ai_router._clean_question(body.question)
    except ai_router.QuestionError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    from ai import jobs as ai_jobs

    job = ai_jobs.enqueue_job(
        session, kind="ask", target="ask",
        params={
            "question": question, "zone_ids": list(scope.zone_ids),
            "user_id": user.id, "username": user.username,
        },
        requested_by=user.id, username=user.username,
    )
    return JSONResponse(status_code=202, content=_job_response(job))


@router.post("/ai/campaigns/{campaign_id}/analyze")
def ai_analyze_campaign(
    campaign_id: str,
    user: User = Depends(require_role("admin", "analyst")),
    session: Session = Depends(get_db),
    ch: Any = Depends(get_ch),
):
    from ai import router as ai_router

    scope = resolve_scope(session, user)
    visible = {z.cf_zone_id for z in scope.all_zones}
    campaign = session.get(Campaign, campaign_id)
    if campaign is None or campaign.zone_id not in visible:
        raise HTTPException(status_code=404, detail="Campaña no encontrada")
    if ch is None:
        raise HTTPException(status_code=503, detail="ClickHouse no disponible")
    from ai import jobs as ai_jobs

    job = ai_jobs.enqueue_job(
        session, kind="analyze_campaign", target=campaign_id,
        params={"campaign_id": campaign_id, "user_id": user.id, "username": user.username},
        requested_by=user.id, username=user.username,
    )
    return JSONResponse(status_code=202, content=_job_response(job))


@router.post("/ai/campaigns/{campaign_id}/agents/{agent_id}")
def ai_campaign_agent(
    campaign_id: str,
    agent_id: str,
    user: User = Depends(require_role("admin", "analyst")),
    session: Session = Depends(get_db),
    ch: Any = Depends(get_ch),
):
    """Encola un agente pequeño concreto sobre una campaña (202 + job)."""
    from ai import agents as ai_agents
    from ai import jobs as ai_jobs

    scope = resolve_scope(session, user)
    visible = {z.cf_zone_id for z in scope.all_zones}
    campaign = session.get(Campaign, campaign_id)
    if campaign is None or campaign.zone_id not in visible:
        raise HTTPException(status_code=404, detail="Campaña no encontrada")
    if agent_id not in ai_agents.AGENTS_BY_ID:
        raise HTTPException(status_code=404, detail="Agente no encontrado")
    if ch is None:
        raise HTTPException(status_code=503, detail="ClickHouse no disponible")
    job = ai_jobs.enqueue_job(
        session, kind="run_agent", target=campaign_id,
        params={"campaign_id": campaign_id, "agent_id": agent_id, "user_id": user.id, "username": user.username},
        requested_by=user.id, username=user.username,
    )
    return JSONResponse(status_code=202, content=_job_response(job))


@router.post("/ai/campaigns/{campaign_id}/chat")
def ai_campaign_chat(
    campaign_id: str,
    body: ChatBody,
    user: User = Depends(require_role("admin", "analyst")),
    session: Session = Depends(get_db),
):
    """Añade una pregunta al chat append-only de la campaña y encola la respuesta (202)."""
    from ai import agents as ai_agents
    from ai import jobs as ai_jobs

    scope = resolve_scope(session, user)
    visible = {z.cf_zone_id for z in scope.all_zones}
    campaign = session.get(Campaign, campaign_id)
    if campaign is None or campaign.zone_id not in visible:
        raise HTTPException(status_code=404, detail="Campaña no encontrada")
    try:
        question = ai_agents.clean_chat_question(body.question)
    except ai_agents.AgentError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    msg = CampaignChatMessage(
        campaign_id=campaign_id, role="user", author_user_id=int(user.id) if user.id is not None else None,
        author_username=user.username, content=question, created_at=utcnow(),
    )
    session.add(msg)
    session.commit()
    session.refresh(msg)
    job = ai_jobs.enqueue_job(
        session, kind="campaign_chat", target=campaign_id,
        params={"campaign_id": campaign_id, "message_id": msg.id, "use_search": bool(body.use_search),
                "user_id": user.id, "username": user.username},
        requested_by=user.id, username=user.username,
    )
    return JSONResponse(status_code=202, content=_job_response(job))


def _job_response(job: LlmJob) -> dict[str, Any]:
    try:
        params = json.loads(job.params_json or "{}")
    except ValueError:
        params = {}
    params.pop("user_id", None)  # no exponer ids internos de más
    result = None
    if job.result_json:
        try:
            result = json.loads(job.result_json)
        except ValueError:
            result = None
    return {
        "id": job.id,
        "job_id": job.id,
        "kind": job.kind,
        "status": job.status,
        "phase": job.phase,
        "progress": job.progress,
        "parts_total": job.parts_total,
        "parts_done": job.parts_done,
        "target": job.target,
        "params": params,
        "result": result,
        "error": job.error,
        "created_at": iso_z(job.created_at) if job.created_at else None,
        "started_at": iso_z(job.started_at) if job.started_at else None,
        "finished_at": iso_z(job.finished_at) if job.finished_at else None,
        "poll_url": f"/api/ai/jobs/{job.id}",
    }


def _get_visible_job(session: Session, user: User, job_id: int) -> LlmJob:
    job = session.get(LlmJob, int(job_id))
    if job is None or (user.role != "admin" and job.requested_by != user.id):
        raise HTTPException(status_code=404, detail="Trabajo IA no encontrado")
    return job


@router.get("/ai/jobs/{job_id}")
def ai_job_status(
    job_id: int,
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
):
    job = _get_visible_job(session, user, job_id)
    return _job_response(job)


@router.post("/ai/jobs/{job_id}/cancel")
def ai_job_cancel(
    job_id: int,
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
):
    from ai import jobs as ai_jobs

    job = _get_visible_job(session, user, job_id)
    cancelled = ai_jobs.cancel_job(session, job)
    session.refresh(job)
    return {"id": job.id, "status": job.status, "cancelled": bool(cancelled)}
