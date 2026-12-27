"""API JSON de la capa IA (proxy autenticado a `ai.router`).

POST /api/ai/campaigns/{campaign_id}/analyze
  - Solo admin/analyst y campañas dentro de su ámbito (mismo aislamiento multi-tenant).
  - Devuelve el análisis validado (JSON) y lo deja guardado en AiAnalysis.
POST /api/ai/ask  {"question": "..."}
  - Consulta ad-hoc en lenguaje natural (cualquier rol autenticado, solo datos
    de su ámbito); guarda la pregunta/respuesta en el historial del usuario.
"""
from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlmodel import Session

from app.auth import current_user, require_role
from app.deps import get_ch, get_db
from app.models import Campaign, User
from app.scope import Scope, resolve_scope
from app.timeutils import iso_z

logger = logging.getLogger("siem.web")

router = APIRouter()


class AskBody(BaseModel):
    question: str = ""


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
        query = ai_router.ask_question(
            body.question, user=user, session=session, ch=ch, zone_ids=scope.zone_ids
        )
    except ai_router.QuestionError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except ai_router.AiError as exc:
        logger.warning("ai_api: consulta ad-hoc falló: %s", exc)
        raise HTTPException(status_code=502, detail=f"No se pudo responder la consulta: {exc}")
    return {
        "id": query.id,
        "question": query.question,
        "answer": query.answer,
        "provider": query.provider,
        "model": query.model,
        "created_at": iso_z(query.created_at),
    }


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
    try:
        analysis = ai_router.analyze_campaign(campaign_id, session=session, ch=ch)
    except ai_router.AiError as exc:
        logger.warning("ai_api: análisis de %s falló: %s", campaign_id, exc)
        raise HTTPException(status_code=502, detail=f"No se pudo analizar con IA: {exc}")
    try:
        payload = json.loads(analysis.payload)
    except (TypeError, ValueError):
        payload = None
    return {
        "campaign_id": campaign_id,
        "provider": analysis.provider,
        "model": analysis.model,
        "verdict": analysis.verdict,
        "confidence": analysis.confidence,
        "created_at": iso_z(analysis.created_at),
        "analysis": payload,
    }
