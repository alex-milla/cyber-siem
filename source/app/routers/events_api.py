"""Endpoints JSON de la consola: /api/stats/daily y /api/events."""
from __future__ import annotations

import ipaddress
import logging
from datetime import date, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlmodel import Session

from app import queries
from app.auth import current_user
from app.deps import get_ch, get_db
from app.models import User
from app.scope import Scope, resolve_scope
from app.timeutils import utcnow

logger = logging.getLogger("siem.web")

router = APIRouter()


def _int_or_none(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _scope_from_request(request: Request, session: Session, user: User) -> Scope:
    tenant = _int_or_none(request.query_params.get("tenant"))
    zone = (request.query_params.get("zone") or "").strip() or None
    return resolve_scope(session, user, tenant, zone)


def _parse_date_param(value: str | None, default: date, name: str) -> date:
    raw = (value or "").strip()
    if not raw:
        return default
    try:
        return date.fromisoformat(raw)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Parámetro '{name}' no válido (AAAA-MM-DD)")


@router.get("/stats/daily")
def stats_daily(
    request: Request,
    days: str = "14",
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
    ch: Any = Depends(get_ch),
):
    """Serie diaria de KPIs para el gráfico del dashboard."""
    n_days = _int_or_none(days)
    if n_days is None:
        raise HTTPException(status_code=400, detail="Parámetro 'days' no válido")
    n_days = max(1, min(n_days, queries.SERIES_MAX_DAYS))
    scope = _scope_from_request(request, session, user)
    if ch is None:
        raise HTTPException(status_code=503, detail="ClickHouse no disponible")
    try:
        rows = queries.fetch_daily_series(ch, scope.zone_ids, days=n_days)
    except Exception:
        logger.exception("api/stats/daily: error consultando ClickHouse")
        raise HTTPException(status_code=503, detail="Error al consultar ClickHouse")

    series = {
        "requests": [r["requests"] for r in rows],
        "blocked": [r["blocked"] for r in rows],
        "unique_ips": [r["unique_ips"] for r in rows],
        "threats": [r["threats"] for r in rows],
    }
    return {
        "labels": [r["label"] for r in rows],
        "series": series,
        "totals": {key: sum(values) for key, values in series.items()},
        "days": n_days,
        "from": rows[0]["label"] if rows else None,
        "to": rows[-1]["label"] if rows else None,
    }


@router.get("/events")
def events_json(
    request: Request,
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
    ch: Any = Depends(get_ch),
):
    """Búsqueda paginada de eventos en JSON (mismos filtros que /events)."""
    qp = request.query_params
    today = utcnow().date()
    date_to = _parse_date_param(qp.get("to"), today, "to")
    date_from = _parse_date_param(qp.get("from"), date_to - timedelta(days=1), "from")
    if date_from > date_to:
        raise HTTPException(status_code=400, detail="'from' no puede ser posterior a 'to'")
    if (date_to - date_from).days + 1 > queries.MAX_RANGE_DAYS:
        raise HTTPException(
            status_code=400,
            detail=f"El rango máximo es de {queries.MAX_RANGE_DAYS} días",
        )

    ip = (qp.get("ip") or "").strip()[:100]
    if ip:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise HTTPException(status_code=400, detail="IP no válida (IPv4 o IPv6)")

    path = (qp.get("path") or "").strip()[:200]
    action = (qp.get("action") or "").strip()[:60]
    page = _int_or_none(qp.get("page")) or 1
    page = max(1, page)
    page_size_raw = _int_or_none(qp.get("page_size"))
    page_size = page_size_raw if page_size_raw is not None else queries.DEFAULT_PAGE_SIZE
    page_size = max(1, min(page_size, queries.MAX_PAGE_SIZE))

    scope = _scope_from_request(request, session, user)
    if not scope.zone_ids:
        return {"items": [], "total": 0, "page": 1, "pages": 0, "page_size": page_size}
    if ch is None:
        raise HTTPException(status_code=503, detail="ClickHouse no disponible")

    filters = queries.EventFilters(
        date_from=date_from,
        date_to=date_to,
        zone_ids=scope.zone_ids,
        ip=ip,
        path=path,
        action=action,
    )
    try:
        result = queries.search_events(ch, filters, page=page, page_size=page_size)
    except Exception:
        logger.exception("api/events: error consultando ClickHouse")
        raise HTTPException(status_code=503, detail="Error al consultar ClickHouse")

    domains = scope.zone_domains()
    return {
        "items": [queries.event_to_json(item, domains) for item in result["items"]],
        "total": result["total"],
        "page": result["page"],
        "pages": result["pages"],
        "page_size": result["page_size"],
    }
