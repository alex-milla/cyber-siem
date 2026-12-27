"""API JSON de la capa IA (proxy autenticado a `ai.router`).

POST /api/ai/campaigns/{campaign_id}/analyze
  - Solo admin/analyst y campañas dentro de su ámbito (mismo aislamiento multi-tenant).
  - Devuelve el análisis validado (JSON) y lo deja guardado en AiAnalysis.
"""
from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlmodel import Session

from app.auth import require_role
from app.deps import get_ch, get_db
from app.models import Campaign, User
from app.scope import resolve_scope
from app.timeutils import iso_z

logger = logging.getLogger("siem.web")

router = APIRouter()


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
