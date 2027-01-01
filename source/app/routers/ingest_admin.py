"""Admin → Ingesta: última pasada, retraso, huecos, truncamientos y matriz de campos."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlmodel import Session

from app.auth import require_role
from app.deps import get_db
from app.ingest_health import recent_alerts, zone_health
from app.models import User
from app.templating import render
from app.timeutils import utcnow
from ingest.fields import load_availability

router = APIRouter()


@router.get("/admin/ingest")
def admin_ingest_page(
    request: Request,
    user: User = Depends(require_role("admin")),
    session: Session = Depends(get_db),
):
    now = utcnow()
    health = zone_health(session, now)
    alerts = recent_alerts(session, None, now, hours=24, limit=100)
    matrix, matrix_warnings = load_availability()
    by_zone: dict[str, Any] = {}
    for entry in matrix.get("zones") or []:
        if not isinstance(entry, dict):
            continue
        by_zone[str(entry.get("zone_id") or "")] = entry
    matrix_rows: list[dict[str, Any]] = []
    for item in health:
        entry = by_zone.get(item["zone_id"]) or {}
        matrix_rows.append({
            "domain": item["domain"],
            "zone_id": item["zone_id"],
            "fields": entry.get("fields") if isinstance(entry.get("fields"), dict) else {},
            "http": entry.get("http_requests_adaptive_groups")
            if isinstance(entry.get("http_requests_adaptive_groups"), dict) else {},
            "field_errors": entry.get("field_errors") if isinstance(entry.get("field_errors"), dict) else {},
        })
    return render(
        request,
        "ingest.html",
        {
            "user": user,
            "now": now,
            "health": health,
            "alerts": alerts,
            "matrix_generated_at": matrix.get("generated_at") or "",
            "matrix_warnings": matrix_warnings,
            "matrix_rows": matrix_rows,
        },
    )
