"""Vistas HTML de la consola (FastAPI + HTMX + Jinja2)."""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import subprocess
import threading
import time
from datetime import date, timedelta
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import FileResponse, RedirectResponse, Response
from sqlmodel import Session, func, select

from app import queries, sysinfo, updater
from app.ingest_health import recent_alerts
from app.auth import (
    COOKIE_NAME,
    create_session,
    current_user,
    hash_password,
    optional_user,
    require_role,
    session_max_age,
    verify_password,
)
from app.deps import get_ch, get_db
from app.models import (
    AgentArtifact,
    AiAnalysis,
    AiQuery,
    Campaign,
    CampaignChatMessage,
    Ioc,
    PollState,
    Tenant,
    User,
)
from app.scope import Scope, resolve_scope
from app.templating import IOC_SOURCES, IOC_TYPES, render
from app.timeutils import ensure_utc, iso_z, utcnow
from app.version import current_version, is_newer, normalize_version
from reports import weekly as weekly_reports

logger = logging.getLogger("siem.web")

router = APIRouter()

ROLES = ("admin", "analyst", "client")
CAMPAIGN_STATUSES = ("new", "analyzed", "confirmed", "false_positive")
MANUAL_CAMPAIGN_STATUSES = ("new", "confirmed", "false_positive")
IOC_OK_MESSAGES = {
    "created": "IoC creado correctamente.",
    "deleted": "IoC eliminado.",
}
USER_OK_MESSAGES = {
    "created": "Usuario creado correctamente.",
    "deleted": "Usuario eliminado.",
    "password": "Contraseña actualizada.",
}
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,50}$")

# Freno a la fuerza bruta en el login: tras LOGIN_MAX_FAILURES fallos para
# (IP, usuario) en LOGIN_LOCK_SECONDS, se responde 429 durante ese periodo.
LOGIN_MAX_FAILURES = 5
LOGIN_LOCK_SECONDS = 300
_LOGIN_FAILURES: dict[tuple[str, str], list[float]] = {}
_LOGIN_LOCK = threading.Lock()


def reset_login_throttle() -> None:
    """Limpia el contador de intentos fallidos (tests / mantenimiento)."""
    with _LOGIN_LOCK:
        _LOGIN_FAILURES.clear()


def _login_key(request: Request, username: str) -> tuple[str, str]:
    host = request.client.host if request.client else "?"
    return (str(host), (username or "").strip().lower())


def _login_is_locked(key: tuple[str, str], now: float) -> bool:
    with _LOGIN_LOCK:
        recent = [t for t in _LOGIN_FAILURES.get(key, []) if now - t < LOGIN_LOCK_SECONDS]
        if recent:
            _LOGIN_FAILURES[key] = recent
        else:
            _LOGIN_FAILURES.pop(key, None)
        return len(recent) >= LOGIN_MAX_FAILURES


def _login_record_failure(key: tuple[str, str], now: float) -> None:
    with _LOGIN_LOCK:
        _LOGIN_FAILURES.setdefault(key, []).append(now)


def _login_clear(key: tuple[str, str]) -> None:
    with _LOGIN_LOCK:
        _LOGIN_FAILURES.pop(key, None)


# --------------------------------------------------------------------------- helpers


def _cookie_secure() -> bool:
    return (os.environ.get("COOKIE_SECURE") or "").strip().lower() in ("1", "true", "yes")


def _safe_next(value: str | None) -> str:
    """Solo permite redirecciones locales ('/algo', nunca '//evil.com')."""
    val = (value or "").strip()
    if not val.startswith("/") or val.startswith("//") or "\\" in val:
        return "/"
    if any(ord(ch) < 32 for ch in val):
        return "/"
    return val


def _parse_int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _scope(session: Session, user: User, tenant: str | None, zone: str | None) -> Scope:
    return resolve_scope(session, user, _parse_int(tenant), (zone or "").strip() or None)


def _visible_zone_ids(scope: Scope) -> set[str]:
    return {z.cf_zone_id for z in scope.all_zones}


def _parse_date(value: str | None, default: date) -> tuple[date, str | None]:
    raw = (value or "").strip()
    if not raw:
        return default, None
    try:
        return date.fromisoformat(raw), None
    except ValueError:
        return default, "Fecha no válida (formato AAAA-MM-DD)."


def _validate_password(password: str) -> str | None:
    if not password or len(password) < 8:
        return "La contraseña debe tener al menos 8 caracteres."
    if len(password.encode("utf-8")) > 72:
        return "La contraseña no puede superar 72 bytes (límite de bcrypt)."
    return None


# --------------------------------------------------------------------------- auth


@router.get("/login")
def login_page(
    request: Request,
    next: str = "",
    session: Session = Depends(get_db),
):
    if optional_user(request, session) is not None:
        return RedirectResponse(_safe_next(next), status_code=303)
    return render(
        request,
        "login.html",
        {"error": None, "next": _safe_next(next), "username": ""},
    )


@router.post("/login")
def login_submit(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    next: str = Form(""),
    session: Session = Depends(get_db),
):
    username = username.strip()
    key = _login_key(request, username)
    now = time.monotonic()
    if _login_is_locked(key, now):
        return render(
            request,
            "login.html",
            {
                "error": "Demasiados intentos fallidos. Espera unos minutos antes de volver a intentarlo.",
                "next": _safe_next(next),
                "username": username,
            },
            status_code=429,
        )
    user = session.exec(select(User).where(User.username == username)).first()
    if user is None or not verify_password(user, password):
        _login_record_failure(key, now)
        return render(
            request,
            "login.html",
            {
                "error": "Usuario o contraseña incorrectos.",
                "next": _safe_next(next),
                "username": username,
            },
            status_code=401,
        )
    _login_clear(key)
    response = RedirectResponse(_safe_next(next), status_code=303)
    response.set_cookie(
        COOKIE_NAME,
        create_session(user),
        max_age=session_max_age(),
        httponly=True,
        samesite="lax",
        secure=_cookie_secure(),
        path="/",
    )
    return response


@router.post("/logout")
def logout():
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(COOKIE_NAME, path="/")
    return response


# --------------------------------------------------------------------------- dashboard


@router.get("/")
def dashboard(
    request: Request,
    tenant: str = "",
    zone: str = "",
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
    ch: Any = Depends(get_ch),
):
    scope = _scope(session, user, tenant, zone)
    zone_ids = scope.zone_ids
    today = utcnow().date()
    summary: dict[str, int | None] = {"requests": 0, "blocked": 0, "unique_ips": 0, "threats": 0}
    error: str | None = None
    if ch is None:
        error = "ClickHouse no disponible: no se pueden mostrar los KPIs ni el gráfico."
        summary = {"requests": None, "blocked": None, "unique_ips": None, "threats": None}
    elif zone_ids:
        try:
            summary = queries.fetch_today_summary(ch, zone_ids, today)
        except Exception:
            logger.exception("dashboard: error consultando KPIs en ClickHouse")
            error = "No se han podido consultar los KPIs en ClickHouse."
            summary = {"requests": None, "blocked": None, "unique_ips": None, "threats": None}

    active_campaigns = 0
    recent_campaigns: list[Campaign] = []
    poll_states: list[dict[str, Any]] = []
    if zone_ids:
        active_campaigns = int(
            session.exec(
                select(func.count())
                .select_from(Campaign)
                .where(Campaign.zone_id.in_(zone_ids), Campaign.status.in_(("new", "analyzed")))
            ).one()
            or 0
        )
        recent_campaigns = list(
            session.exec(
                select(Campaign)
                .where(Campaign.zone_id.in_(zone_ids))
                .order_by(Campaign.started_at.desc())
                .limit(5)
            ).all()
        )
        domain_by_id = {z.cf_zone_id: z.domain for z in scope.all_zones}
        states = session.exec(select(PollState).where(PollState.zone_id.in_(zone_ids))).all()
        poll_states = sorted(
            ({"domain": domain_by_id.get(s.zone_id, s.zone_id), "last_ts": s.last_ts} for s in states),
            key=lambda item: item["domain"],
        )
    try:
        ingest_alerts = recent_alerts(session, zone_ids, utcnow(), hours=24, limit=20)
    except Exception:  # noqa: BLE001 - la salud de ingesta nunca rompe el dashboard
        ingest_alerts = []

    chart_url = "/api/stats/daily?" + urlencode({"days": 14, **scope.scope_params()})
    disk = sysinfo.collect_disk_info(ch) if user.role == "admin" else None
    return render(
        request,
        "dashboard.html",
        {
            "user": user,
            "scope": scope,
            "summary": summary,
            "error": error,
            "today": today,
            "active_campaigns": active_campaigns,
            "recent_campaigns": recent_campaigns,
            "poll_states": poll_states,
            "ingest_alerts": ingest_alerts,
            "chart_url": chart_url,
            "zone_domains": scope.zone_domains(),
            "zone_meta": scope.zone_meta(),
            "disk": disk,
        },
    )


# --------------------------------------------------------------------------- events explorer


def _events_context(scope: Scope, ch: Any, params: dict[str, str]) -> dict[str, Any]:
    today = utcnow().date()
    errors: list[str] = []

    date_to, err = _parse_date(params.get("to"), today)
    if err:
        errors.append(err)
    default_from = date_to - timedelta(days=1)
    date_from, err = _parse_date(params.get("from"), default_from)
    if err:
        errors.append(err)
    if date_from > date_to:
        errors.append("La fecha 'desde' no puede ser posterior a 'hasta'.")
    elif (date_to - date_from).days + 1 > queries.MAX_RANGE_DAYS:
        errors.append(f"El rango máximo de búsqueda es de {queries.MAX_RANGE_DAYS} días.")

    ip = (params.get("ip") or "").strip()[:100]
    if ip:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            errors.append("La IP introducida no es válida (IPv4 o IPv6).")

    path = (params.get("path") or "").strip()[:200]
    action = (params.get("action") or "").strip()[:60]
    page = _parse_int(params.get("page")) or 1
    page = max(1, page)

    filters = queries.EventFilters(
        date_from=date_from,
        date_to=date_to,
        zone_ids=scope.zone_ids,
        ip=ip,
        path=path,
        action=action,
    )
    result: dict[str, Any] = {"items": [], "total": 0, "page": 1, "pages": 0, "page_size": queries.DEFAULT_PAGE_SIZE}
    if not errors and scope.zone_ids:
        if ch is None:
            errors.append("ClickHouse no disponible: no se pueden consultar eventos.")
        else:
            try:
                result = queries.search_events(ch, filters, page=page)
            except Exception:
                logger.exception("events: error consultando ClickHouse")
                errors.append("Error al consultar los eventos en ClickHouse.")

    base = {
        "from": date_from.isoformat(),
        "to": date_to.isoformat(),
        "ip": ip,
        "path": path,
        "action": action,
    }
    prev_url: str | None = None
    next_url: str | None = None
    if result["pages"]:
        if result["page"] > 1:
            prev_url = "/events" + scope.qs(page=result["page"] - 1, **base)
        if result["page"] < result["pages"]:
            next_url = "/events" + scope.qs(page=result["page"] + 1, **base)

    action_values = sorted(set(queries.ACTIONS) | ({action} if action else set()))
    return {
        "user": scope.user,
        "scope": scope,
        "filters": base,
        "result": result,
        "errors": errors,
        "zone_domains": scope.zone_domains(),
        "zone_meta": scope.zone_meta(),
        "action_values": action_values,
        "prev_url": prev_url,
        "next_url": next_url,
    }


@router.get("/events")
def events_page(
    request: Request,
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
    ch: Any = Depends(get_ch),
):
    tenant = request.query_params.get("tenant", "")
    zone = request.query_params.get("zone", "")
    scope = _scope(session, user, tenant, zone)
    ctx = _events_context(scope, ch, dict(request.query_params))
    template = "partials/events_table.html" if request.headers.get("HX-Request") == "true" else "events.html"
    return render(request, template, ctx)


# --------------------------------------------------------------------------- campaigns


@router.get("/campaigns")
def campaigns_page(
    request: Request,
    tenant: str = "",
    zone: str = "",
    status: str = "",
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
):
    scope = _scope(session, user, tenant, zone)
    status_filter = status if status in CAMPAIGN_STATUSES else ""
    campaigns: list[Campaign] = []
    if scope.zone_ids:
        stmt = select(Campaign).where(Campaign.zone_id.in_(scope.zone_ids))
        if status_filter:
            stmt = stmt.where(Campaign.status == status_filter)
        campaigns = list(session.exec(stmt.order_by(Campaign.started_at.desc())).all())
    return render(
        request,
        "campaigns.html",
        {
            "user": user,
            "scope": scope,
            "campaigns": campaigns,
            "status_filter": status_filter,
            "zone_domains": scope.zone_domains(),
            "zone_meta": scope.zone_meta(),
            "can_edit": user.role in ("admin", "analyst"),
        },
    )


CAMPAIGN_OK_MESSAGES = {
    "analyzed": "Análisis con IA completado.",
    "queued": "Análisis con IA en cola; el resultado aparecerá aquí al terminar.",
    "agent_queued": "Agente en cola; el resultado aparecerá aquí al terminar.",
    "chat_queued": "Pregunta en cola; la respuesta aparecerá en el chat al terminar.",
    "ioc_saved": "IoC guardado correctamente (fuente ai).",
    "ioc_exists": "Ese IoC ya existía con fuente ai.",
}
CAMPAIGN_JOB_KINDS = ("analyze_campaign", "run_agent", "campaign_chat")


def _campaign_for_scope(session: Session, user: User, campaign_id: str, tenant: str, zone: str) -> tuple[Scope, Campaign]:
    scope = _scope(session, user, tenant, zone)
    campaign = session.get(Campaign, campaign_id)
    if campaign is None or campaign.zone_id not in _visible_zone_ids(scope):
        raise HTTPException(status_code=404, detail="Campaña no encontrada")
    return scope, campaign


def _render_campaign_detail(
    request: Request,
    campaign_id: str,
    scope: Scope,
    user: User,
    session: Session,
    ch: Any,
    *,
    message: str | None = None,
    error: str | None = None,
    job: Any = None,
    status_code: int = 200,
):
    campaign = session.get(Campaign, campaign_id)
    if campaign is None:  # defensivo: no debería ocurrir tras validar el ámbito
        raise HTTPException(status_code=404, detail="Campaña no encontrada")

    # Evidencia de la campaña (una sola pasada por render, v0.0.0.18):
    # `build_campaign_evidence` ya incluye el contexto base, así que la sección
    # «Contexto» se alimenta de la misma estructura sin repetir sus consultas.
    # Si la evidencia falla se degrada a intentar solo el contexto (como antes).
    context: dict[str, Any] | None = None
    context_error: str | None = None
    evidence: dict[str, Any] | None = None
    evidence_error: str | None = None
    attack_routes: list[dict[str, Any]] = []
    if ch is None:
        context_error = "ClickHouse no disponible: no se puede calcular el contexto de la campaña."
        evidence_error = "ClickHouse no disponible: no se pueden calcular la evidencia ni el contexto de la campaña."
    else:
        from detection import correlation as detection_correlation

        try:
            evidence = detection_correlation.build_campaign_evidence(
                campaign_id, session=session, ch=ch, max_events=600
            )
        except Exception:  # noqa: BLE001 - la ficha debe seguir funcionando sin evidencia
            logger.exception("campaign_detail: no se pudo construir la evidencia de %s", campaign_id)
            evidence = None
            evidence_error = "No se ha podido calcular la evidencia detallada de la campaña en ClickHouse."
            try:
                context = detection_correlation.build_campaign_context(campaign_id, session=session, ch=ch)
            except Exception:  # noqa: BLE001 - el detalle debe seguir funcionando sin contexto
                logger.exception("campaign_detail: no se pudo construir el contexto de %s", campaign_id)
                context_error = "No se ha podido calcular el contexto de la campaña en ClickHouse."
        else:
            # La evidencia extiende el contexto (mismas claves + detalle), así que
            # la sección «Contexto de la campaña» reutiliza estos datos.
            context = evidence
            try:
                attack_routes = detection_correlation.derive_attack_routes(evidence.get("raw_events") or [])
            except Exception:  # noqa: BLE001 - las rutas son un extra, nunca rompen la ficha
                logger.exception("campaign_detail: no se pudieron derivar las rutas de %s", campaign_id)
                attack_routes = []

    analysis = session.exec(
        select(AiAnalysis)
        .where(AiAnalysis.campaign_id == campaign_id)
        .order_by(AiAnalysis.created_at.desc(), AiAnalysis.id.desc())
    ).first()
    payload: dict[str, Any] | None = None
    if analysis is not None:
        try:
            parsed = json.loads(analysis.payload)
            if isinstance(parsed, dict):
                payload = parsed
        except (TypeError, ValueError):
            payload = None
    ioc_candidate_rows: list[dict[str, Any]] = []
    if payload:
        for cand in payload.get("ioc_candidates") or []:
            if not isinstance(cand, dict):
                continue
            value = str(cand.get("value") or "").strip()
            if not value:
                continue
            ioc_candidate_rows.append({
                "type": cand.get("type", "other"), "value": value,
                "role": cand.get("reason", ""), "count": 0,
                "confidence": cand.get("confidence", 0), "source": "informe",
            })
    meta = scope.zone_meta()
    zone_meta = meta.get(campaign.zone_id) or {"domain": campaign.zone_id, "tenant": "", "color": ""}
    domain_by_id = {z.cf_zone_id: z.domain for z in scope.all_zones}

    # Artefactos de los agentes pequeños (extracción / OSINT)
    artifacts: dict[str, dict[str, Any]] = {}
    for agent_id in ("extractor_indicadores", "osint_web"):
        art = session.exec(
            select(AgentArtifact)
            .where(AgentArtifact.campaign_id == campaign_id, AgentArtifact.agent_id == agent_id)
            .order_by(AgentArtifact.created_at.desc(), AgentArtifact.id.desc())
        ).first()
        if art is not None:
            try:
                parsed_art = json.loads(art.payload or "{}")
                if not isinstance(parsed_art, dict):
                    parsed_art = {}
            except (TypeError, ValueError):
                parsed_art = {}
            artifacts[agent_id] = {
                "id": art.id, "provider": art.provider, "model": art.model,
                "created_at": art.created_at, "payload": parsed_art,
            }

    # Informes IA a medida (agente informe_personalizado, los 3 últimos)
    custom_reports: list[dict[str, Any]] = []
    for art in session.exec(
        select(AgentArtifact)
        .where(AgentArtifact.campaign_id == campaign_id, AgentArtifact.agent_id == "informe_personalizado")
        .order_by(AgentArtifact.created_at.desc(), AgentArtifact.id.desc())
        .limit(3)
    ).all():
        try:
            parsed_cr = json.loads(art.payload or "{}")
            if not isinstance(parsed_cr, dict):
                parsed_cr = {}
        except (TypeError, ValueError):
            parsed_cr = {}
        custom_reports.append({
            "id": art.id, "provider": art.provider, "model": art.model,
            "created_at": art.created_at, "payload": parsed_cr,
        })

    # Hilo de chat append-only de la campaña
    chat_messages: list[dict[str, Any]] = []
    for msg in session.exec(
        select(CampaignChatMessage)
        .where(CampaignChatMessage.campaign_id == campaign_id)
        .order_by(CampaignChatMessage.id.asc())
    ).all():
        try:
            chat_meta = json.loads(msg.sources_json or "{}")
            if not isinstance(chat_meta, dict):
                chat_meta = {}
        except (TypeError, ValueError):
            chat_meta = {}
        correction = None
        if msg.correction_of_id:
            correction = session.get(CampaignChatMessage, int(msg.correction_of_id))
        chat_messages.append({
            "id": msg.id, "role": msg.role, "content": msg.content, "author": msg.author_username,
            "provider": msg.provider, "model": msg.model, "created_at": msg.created_at,
            "meta": chat_meta, "correction_of": correction.id if correction is not None else msg.correction_of_id,
            "correction_excerpt": (correction.content if correction is not None else "")[:400],
        })

    from ai import agents as ai_agents

    # Mapa de tipos de indicador del agente a tipos de IoC válidos
    ioc_type_map = {
        "ip": "ip", "asn": "asn", "domain": "domain", "user_agent": "user_agent",
        "path": "path_pattern", "path_pattern": "path_pattern", "user-agent": "user_agent",
    }
    ev_started = ensure_utc(campaign.started_at)
    ev_ended = ensure_utc(campaign.ended_at or campaign.started_at)
    return render(
        request,
        "campaign.html",
        {
            "user": user,
            "scope": scope,
            "campaign": campaign,
            "domain": zone_meta["domain"],
            "tenant_name": zone_meta["tenant"],
            "zone_color": zone_meta["color"],
            "analysis": analysis,
            "payload": payload,
            "context": context,
            "context_error": context_error,
            "evidence": evidence,
            "evidence_error": evidence_error,
            "attack_routes": attack_routes,
            "events_from": ev_started.strftime("%Y-%m-%d"),
            "events_to": ev_ended.strftime("%Y-%m-%d"),
            "can_edit": user.role in ("admin", "analyst"),
            "manual_statuses": MANUAL_CAMPAIGN_STATUSES,
            "zone_domains": domain_by_id,
            "zone_meta": meta,
            "message": message,
            "error": error,
            "job": job,
            "reload_url": f"/campaigns/{campaign_id}{scope.qs()}",
            "agents": ai_agents.list_agents(),
            "artifacts": artifacts,
            "extractor": artifacts.get("extractor_indicadores"),
            "osint": artifacts.get("osint_web"),
            "custom_reports": custom_reports,
            "chat_messages": chat_messages,
            "ioc_type_map": ioc_type_map,
            "ioc_candidate_rows": ioc_candidate_rows,
        },
        status_code=status_code,
    )


def _visible_job(session: Session, user: User, job_param: str, *, kind: str | tuple[str, ...], target: str | None = None):
    """Devuelve el LlmJob si el usuario puede verlo (propietario o admin) y es del tipo indicado."""
    from app.models import LlmJob

    raw = (job_param or "").strip()
    if not raw:
        return None
    job_id = _parse_int(raw)
    if job_id is None:
        return None
    job = session.get(LlmJob, job_id)
    kinds = (kind,) if isinstance(kind, str) else tuple(kind)
    if job is None or job.kind not in kinds:
        return None
    if user.role != "admin" and job.requested_by != user.id:
        return None
    if target is not None and job.target != target:
        return None
    return job


@router.get("/campaigns/{campaign_id}")
def campaign_detail(
    campaign_id: str,
    request: Request,
    tenant: str = "",
    zone: str = "",
    ok: str = "",
    job: str = "",
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
    ch: Any = Depends(get_ch),
):
    scope, _campaign = _campaign_for_scope(session, user, campaign_id, tenant, zone)
    visible_job = _visible_job(session, user, job, kind=CAMPAIGN_JOB_KINDS, target=campaign_id)
    return _render_campaign_detail(
        request,
        campaign_id,
        scope,
        user,
        session,
        ch,
        message=CAMPAIGN_OK_MESSAGES.get(ok),
        job=visible_job,
    )


@router.post("/campaigns/{campaign_id}/analyze")
def campaign_analyze(
    campaign_id: str,
    request: Request,
    tenant: str = Form(""),
    zone: str = Form(""),
    user: User = Depends(require_role("admin", "analyst")),
    session: Session = Depends(get_db),
    ch: Any = Depends(get_ch),
):
    """Encola el análisis IA de la campaña en segundo plano y vuelve al detalle con el job."""
    scope, _campaign = _campaign_for_scope(session, user, campaign_id, tenant, zone)
    if ch is None:
        return _render_campaign_detail(
            request,
            campaign_id,
            scope,
            user,
            session,
            ch,
            error="ClickHouse no disponible: no se puede analizar la campaña con IA.",
            status_code=503,
        )
    from ai import jobs as ai_jobs

    try:
        queued = ai_jobs.enqueue_job(
            session, kind="analyze_campaign", target=campaign_id,
            params={"campaign_id": campaign_id, "user_id": user.id, "username": user.username},
            requested_by=user.id, username=user.username,
        )
    except Exception as exc:  # noqa: BLE001
        logger.exception("campaign_analyze: no se pudo encolar")
        return _render_campaign_detail(
            request, campaign_id, scope, user, session, ch,
            error=f"No se pudo encolar el análisis con IA: {exc}", status_code=500,
        )
    return RedirectResponse(f"/campaigns/{campaign_id}{scope.qs(ok='queued', job=queued.id)}", status_code=303)


@router.post("/campaigns/{campaign_id}/agents/{agent_id}")
def campaign_run_agent(
    campaign_id: str,
    agent_id: str,
    request: Request,
    tenant: str = Form(""),
    zone: str = Form(""),
    user: User = Depends(require_role("admin", "analyst")),
    session: Session = Depends(get_db),
    ch: Any = Depends(get_ch),
):
    """Encola un agente pequeño concreto (extracción, OSINT o informe) para la campaña."""
    from ai import agents as ai_agents
    from ai import jobs as ai_jobs

    scope, _campaign = _campaign_for_scope(session, user, campaign_id, tenant, zone)
    if agent_id not in ai_agents.AGENTS_BY_ID:
        raise HTTPException(status_code=404, detail="Agente no encontrado")
    if ch is None:
        return _render_campaign_detail(
            request, campaign_id, scope, user, session, ch,
            error="ClickHouse no disponible: no se puede ejecutar el agente.", status_code=503,
        )
    try:
        queued = ai_jobs.enqueue_job(
            session, kind="run_agent", target=campaign_id,
            params={"campaign_id": campaign_id, "agent_id": agent_id, "user_id": user.id, "username": user.username},
            requested_by=user.id, username=user.username,
        )
    except Exception as exc:  # noqa: BLE001
        logger.exception("campaign_run_agent: no se pudo encolar")
        return _render_campaign_detail(
            request, campaign_id, scope, user, session, ch,
            error=f"No se pudo encolar el agente: {exc}", status_code=500,
        )
    return RedirectResponse(
        f"/campaigns/{campaign_id}{scope.qs(ok='agent_queued', job=queued.id)}#agentes", status_code=303
    )


@router.post("/campaigns/{campaign_id}/chat")
def campaign_chat_submit(
    campaign_id: str,
    request: Request,
    question: str = Form(""),
    use_search: str = Form(""),
    tenant: str = Form(""),
    zone: str = Form(""),
    user: User = Depends(require_role("admin", "analyst")),
    session: Session = Depends(get_db),
):
    """Añade la pregunta del analista al hilo (append-only) y encola la respuesta IA."""
    from ai import agents as ai_agents
    from ai import jobs as ai_jobs

    scope, _campaign = _campaign_for_scope(session, user, campaign_id, tenant, zone)
    try:
        text = ai_agents.clean_chat_question(question)
    except ai_agents.AgentError as exc:
        return _render_campaign_detail(
            request, campaign_id, scope, user, session, None, error=str(exc), status_code=400,
        )
    msg = CampaignChatMessage(
        campaign_id=campaign_id, role="user", author_user_id=int(user.id) if user.id is not None else None,
        author_username=user.username, content=text, created_at=utcnow(),
    )
    session.add(msg)
    session.commit()
    session.refresh(msg)
    try:
        queued = ai_jobs.enqueue_job(
            session, kind="campaign_chat", target=campaign_id,
            params={"campaign_id": campaign_id, "message_id": msg.id, "use_search": bool(use_search),
                    "user_id": user.id, "username": user.username},
            requested_by=user.id, username=user.username,
        )
    except Exception as exc:  # noqa: BLE001
        logger.exception("campaign_chat_submit: no se pudo encolar")
        return RedirectResponse(f"/campaigns/{campaign_id}{scope.qs()}#chat", status_code=303)
    return RedirectResponse(
        f"/campaigns/{campaign_id}{scope.qs(ok='chat_queued', job=queued.id)}#chat", status_code=303
    )


@router.post("/campaigns/{campaign_id}/iocs")
def campaign_save_ioc(
    campaign_id: str,
    request: Request,
    type: str = Form(""),
    value: str = Form(""),
    tenant: str = Form(""),
    zone: str = Form(""),
    user: User = Depends(require_role("admin", "analyst")),
    session: Session = Depends(get_db),
):
    """Guarda manualmente un IoC candidato mostrado en el informe (fuente `ai`)."""
    scope, _campaign = _campaign_for_scope(session, user, campaign_id, tenant, zone)
    ioc_type = (type or "").strip().lower()
    ioc_value = (value or "").strip()[:500]
    ok = "ioc_saved"
    if ioc_type not in IOC_TYPES or not ioc_value:
        return _render_campaign_detail(
            request, campaign_id, scope, user, session, None,
            error="IoC no válido: tipo o valor incorrecto.", status_code=400,
        )
    if ioc_type == "ip":
        try:
            ioc_value = str(ipaddress.ip_address(ioc_value))
        except ValueError:
            return _render_campaign_detail(
                request, campaign_id, scope, user, session, None,
                error="El valor no es una IP válida.", status_code=400,
            )
    exists = session.exec(
        select(Ioc).where(Ioc.type == ioc_type, Ioc.value == ioc_value, Ioc.source == "ai")
    ).first()
    if exists is None:
        session.add(Ioc(type=ioc_type, value=ioc_value, source="ai", created_at=utcnow()))
        session.commit()
    else:
        ok = "ioc_exists"
    return RedirectResponse(
        f"/campaigns/{campaign_id}{scope.qs(ok=ok)}#indicadores", status_code=303
    )


@router.post("/campaigns/{campaign_id}/status")
def campaign_set_status(
    campaign_id: str,
    status: str = Form(""),
    tenant: str = Form(""),
    zone: str = Form(""),
    user: User = Depends(require_role("admin", "analyst")),
    session: Session = Depends(get_db),
):
    if status not in MANUAL_CAMPAIGN_STATUSES:
        raise HTTPException(status_code=400, detail="Estado no válido")
    scope = _scope(session, user, tenant, zone)
    campaign = session.get(Campaign, campaign_id)
    if campaign is None or campaign.zone_id not in _visible_zone_ids(scope):
        raise HTTPException(status_code=404, detail="Campaña no encontrada")
    campaign.status = status
    session.add(campaign)
    session.commit()
    qs = scope.qs()
    return RedirectResponse(f"/campaigns/{campaign_id}{qs}", status_code=303)


# --------------------------------------------------------------------------- exportación de campaña


def _latest_artifact(session: Session, campaign_id: str, agent_id: str) -> AgentArtifact | None:
    return session.exec(
        select(AgentArtifact)
        .where(AgentArtifact.campaign_id == campaign_id, AgentArtifact.agent_id == agent_id)
        .order_by(AgentArtifact.created_at.desc(), AgentArtifact.id.desc())
    ).first()


def _campaign_report_pdf(campaign_id: str, html_text: str):
    """Renderiza el informe HTML a PDF con weasyprint (como los informes semanales)."""
    import tempfile
    from pathlib import Path

    try:
        from reports.weekly import render_pdf
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=503, detail=f"PDF no disponible: {type(exc).__name__}: {exc}")
    fd, tmp_path = tempfile.mkstemp(suffix=".pdf", prefix=f"siem_{campaign_id}_")
    os.close(fd)
    try:
        error = render_pdf(html_text, Path(tmp_path))
        if error:
            raise HTTPException(status_code=503, detail=f"PDF no disponible: {error}")
        from starlette.background import BackgroundTask

        return FileResponse(
            tmp_path, media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{campaign_id}_informe.pdf"'},
            background=BackgroundTask(os.unlink, tmp_path),
        )
    except HTTPException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    except Exception:  # noqa: BLE001
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


@router.post("/campaigns/{campaign_id}/custom-report")
def campaign_custom_report(
    campaign_id: str,
    request: Request,
    instructions: str = Form(""),
    tenant: str = Form(""),
    zone: str = Form(""),
    user: User = Depends(require_role("admin", "analyst")),
    session: Session = Depends(get_db),
    ch: Any = Depends(get_ch),
):
    """Encola el agente «Informe a medida» con las instrucciones libres del analista."""
    from ai import agents as ai_agents
    from ai import jobs as ai_jobs

    scope, _campaign = _campaign_for_scope(session, user, campaign_id, tenant, zone)
    try:
        text = ai_agents.clean_custom_instructions(instructions)
    except ai_agents.AgentError as exc:
        return _render_campaign_detail(
            request, campaign_id, scope, user, session, None, error=str(exc), status_code=400,
        )
    if ch is None:
        return _render_campaign_detail(
            request, campaign_id, scope, user, session, ch,
            error="ClickHouse no disponible: no se puede generar el informe a medida.",
            status_code=503,
        )
    try:
        queued = ai_jobs.enqueue_job(
            session, kind="run_agent", target=campaign_id,
            params={"campaign_id": campaign_id, "agent_id": "informe_personalizado",
                    "instructions": text, "user_id": user.id, "username": user.username},
            requested_by=user.id, username=user.username,
        )
    except Exception as exc:  # noqa: BLE001
        logger.exception("campaign_custom_report: no se pudo encolar")
        return _render_campaign_detail(
            request, campaign_id, scope, user, session, ch,
            error=f"No se pudo encolar el informe a medida: {exc}", status_code=500,
        )
    return RedirectResponse(
        f"/campaigns/{campaign_id}{scope.qs(ok='agent_queued', job=queued.id)}#analisis", status_code=303
    )


@router.get("/campaigns/{campaign_id}/chat/{message_id}/tabla.csv")
def campaign_chat_table_csv(
    campaign_id: str,
    message_id: str,
    tenant: str = "",
    zone: str = "",
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
):
    """Descarga en CSV la tabla de datos que el agente de chat adjuntó a un mensaje."""
    from app import exports as app_exports

    scope, _campaign = _campaign_for_scope(session, user, campaign_id, tenant, zone)
    msg_id = _parse_int(message_id)
    if msg_id is None:
        raise HTTPException(status_code=404, detail="Mensaje no encontrado")
    msg = session.get(CampaignChatMessage, msg_id)
    if msg is None or msg.campaign_id != campaign_id or msg.role != "assistant":
        raise HTTPException(status_code=404, detail="Mensaje no encontrado")
    meta: dict[str, Any] = {}
    try:
        parsed_meta = json.loads(msg.sources_json or "{}")
        if isinstance(parsed_meta, dict):
            meta = parsed_meta
    except (TypeError, ValueError):
        meta = {}
    table = meta.get("data_table")
    if not isinstance(table, dict) or not table.get("columns"):
        raise HTTPException(status_code=404, detail="Este mensaje no incluye tabla de datos.")
    rows = [[("" if c is None else c) for c in (r if isinstance(r, list) else [r])]
            for r in (table.get("rows") or [])]
    text = app_exports.csv_text([str(c) for c in (table.get("columns") or [])], rows)
    return Response(
        content=text,
        media_type=app_exports.MEDIA_TYPES["csv"],
        headers={"Content-Disposition": f'attachment; filename="{campaign_id}_chat_{msg_id}.csv"'},
    )


@router.get("/campaigns/{campaign_id}/export")
def campaign_export(
    campaign_id: str,
    dataset: str = "",
    format_: str = Query("", alias="format"),
    tenant: str = "",
    zone: str = "",
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
    ch: Any = Depends(get_ch),
):
    """Descarga determinista de datos de la campaña (CSV/JSON/MD), ámbito validado."""
    from app import exports as app_exports

    scope, campaign = _campaign_for_scope(session, user, campaign_id, tenant, zone)
    spec = app_exports.DATASETS.get((dataset or "").strip())
    if spec is None:
        raise HTTPException(status_code=400, detail=f"Dataset de exportación no válido: {dataset or '—'}")
    fmt = (format_ or "").strip() or spec["formats"][0]
    if fmt not in spec["formats"]:
        raise HTTPException(status_code=400, detail=f"Formato no válido para «{dataset}»: {fmt or '—'}")

    if spec["requires"] == "evidencia":
        if ch is None:
            raise HTTPException(status_code=503, detail="ClickHouse no disponible: no se pueden exportar los datos de la campaña.")
        try:
            from detection import correlation as detection_correlation

            evidence = detection_correlation.build_campaign_evidence(
                campaign_id, session=session, ch=ch, max_events=600
            )
        except Exception:  # noqa: BLE001
            logger.exception("campaign_export: no se pudo construir la evidencia de %s", campaign_id)
            raise HTTPException(status_code=503, detail="No se ha podido calcular la evidencia de la campaña en ClickHouse.")
        if fmt == "json":
            text = (app_exports.evidence_json(evidence) if dataset == "evidencia"
                    else app_exports.evidence_dataset_json(dataset, evidence))
        else:
            text = app_exports.evidence_csv(dataset, evidence)
    elif spec["requires"] == "extractor":
        art = _latest_artifact(session, campaign_id, "extractor_indicadores")
        payload: dict[str, Any] = {}
        if art is not None:
            try:
                parsed = json.loads(art.payload or "{}")
                payload = parsed if isinstance(parsed, dict) else {}
            except (TypeError, ValueError):
                payload = {}
        if not payload.get("indicators"):
            raise HTTPException(status_code=404, detail="Sin extracción de indicadores todavía: ejecuta antes «Extraer indicadores» o «Analizar con IA».")
        text = app_exports.indicators_csv(payload) if fmt == "csv" else app_exports.indicators_json(payload)
    elif spec["requires"] == "analisis":
        analysis = session.exec(
            select(AiAnalysis)
            .where(AiAnalysis.campaign_id == campaign_id)
            .order_by(AiAnalysis.created_at.desc(), AiAnalysis.id.desc())
        ).first()
        if analysis is None:
            raise HTTPException(status_code=404, detail="Sin análisis IA todavía: usa «Analizar con IA» antes de exportar el informe.")
        try:
            parsed = json.loads(analysis.payload)
            payload = parsed if isinstance(parsed, dict) else {}
        except (TypeError, ValueError):
            payload = {}
        meta = scope.zone_meta()
        zone_meta = meta.get(campaign.zone_id) or {"domain": campaign.zone_id, "tenant": "", "color": ""}
        report_kwargs = {
            "campaign": campaign, "domain": zone_meta["domain"], "tenant_name": zone_meta["tenant"],
            "payload": payload, "provider": analysis.provider, "model": analysis.model,
            "created_at": analysis.created_at,
        }
        if fmt == "md":
            text = app_exports.analysis_markdown(**report_kwargs)
        elif fmt == "json":
            text = app_exports.analysis_json(payload)
        elif fmt == "html":
            return Response(
                content=app_exports.analysis_html(**report_kwargs),
                media_type="text/html; charset=utf-8",
                headers={"Content-Disposition": f'inline; filename="{campaign_id}_informe.html"'},
            )
        else:  # pdf
            return _campaign_report_pdf(campaign_id, app_exports.analysis_html(**report_kwargs))
    elif spec["requires"] == "informe_medida":
        art = _latest_artifact(session, campaign_id, "informe_personalizado")
        art_payload: dict[str, Any] = {}
        if art is not None:
            try:
                parsed = json.loads(art.payload or "{}")
                art_payload = parsed if isinstance(parsed, dict) else {}
            except (TypeError, ValueError):
                art_payload = {}
        if not art_payload.get("report_md"):
            raise HTTPException(status_code=404, detail="Sin informe a medida todavía: escribe las instrucciones y ejecuta el agente «Informe a medida».")
        text = (art_payload["report_md"] if fmt == "md"
                else json.dumps(art_payload, ensure_ascii=False, indent=2, default=str))
    else:  # chat
        messages: list[dict[str, Any]] = []
        for msg in session.exec(
            select(CampaignChatMessage)
            .where(CampaignChatMessage.campaign_id == campaign_id)
            .order_by(CampaignChatMessage.id.asc())
        ).all():
            messages.append({
                "id": msg.id, "role": msg.role, "content": msg.content,
                "author": msg.author_username, "provider": msg.provider, "model": msg.model,
                "created_at": msg.created_at, "correction_of": msg.correction_of_id,
            })
        meta = scope.zone_meta()
        zone_meta = meta.get(campaign.zone_id) or {"domain": campaign.zone_id, "tenant": "", "color": ""}
        text = app_exports.chat_markdown(campaign=campaign, domain=zone_meta["domain"], messages=messages)

    filename = f"{campaign_id}_{dataset}.{fmt}"
    return Response(
        content=text,
        media_type=app_exports.MEDIA_TYPES[fmt],
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# --------------------------------------------------------------------------- IoCs


def _iocs_page(
    request: Request,
    session: Session,
    user: User,
    *,
    error: str | None = None,
    ok: str = "",
    type_filter: str = "",
    q: str = "",
    form: dict[str, str] | None = None,
    status_code: int = 200,
):
    stmt = select(Ioc)
    if type_filter in IOC_TYPES:
        stmt = stmt.where(Ioc.type == type_filter)
    else:
        type_filter = ""
    q = q.strip()
    if q:
        stmt = stmt.where(Ioc.value.contains(q))
    iocs = list(session.exec(stmt.order_by(Ioc.created_at.desc(), Ioc.id.desc())).all())
    return render(
        request,
        "iocs.html",
        {
            "user": user,
            "iocs": iocs,
            "error": error,
            "message": IOC_OK_MESSAGES.get(ok),
            "type_filter": type_filter,
            "q": q,
            "form": form or {"type": "ip", "value": "", "source": "manual"},
        },
        status_code=status_code,
    )


@router.get("/iocs")
def iocs_page(
    request: Request,
    type: str = "",
    q: str = "",
    ok: str = "",
    user: User = Depends(require_role("admin", "analyst")),
    session: Session = Depends(get_db),
):
    return _iocs_page(request, session, user, ok=ok, type_filter=type, q=q)


@router.post("/iocs")
def iocs_create(
    request: Request,
    type: str = Form(""),
    value: str = Form(""),
    source: str = Form(""),
    user: User = Depends(require_role("admin", "analyst")),
    session: Session = Depends(get_db),
):
    ioc_type = type.strip().lower()
    ioc_value = value.strip()[:500]
    ioc_source = source.strip().lower()
    error: str | None = None
    if ioc_type not in IOC_TYPES:
        error = "Tipo de IoC no válido."
    elif not ioc_value:
        error = "El valor del IoC no puede estar vacío."
    elif ioc_source not in IOC_SOURCES:
        error = "Fuente de IoC no válida."
    elif ioc_type == "ip":
        try:
            ioc_value = str(ipaddress.ip_address(ioc_value))
        except ValueError:
            error = "El valor no es una IP válida (IPv4 o IPv6)."
    if error is None:
        exists = session.exec(
            select(Ioc).where(Ioc.type == ioc_type, Ioc.value == ioc_value, Ioc.source == ioc_source)
        ).first()
        if exists is not None:
            error = "Ese IoC ya existe con el mismo tipo y fuente."
    if error is not None:
        return _iocs_page(
            request,
            session,
            user,
            error=error,
            form={"type": ioc_type or "ip", "value": value.strip(), "source": ioc_source or "manual"},
            status_code=400,
        )
    session.add(Ioc(type=ioc_type, value=ioc_value, source=ioc_source, created_at=utcnow()))
    session.commit()
    return RedirectResponse("/iocs?ok=created", status_code=303)


@router.post("/iocs/{ioc_id}/delete")
def iocs_delete(
    ioc_id: int,
    user: User = Depends(require_role("admin", "analyst")),
    session: Session = Depends(get_db),
):
    ioc = session.get(Ioc, ioc_id)
    if ioc is None:
        raise HTTPException(status_code=404, detail="IoC no encontrado")
    session.delete(ioc)
    session.commit()
    return RedirectResponse("/iocs?ok=deleted", status_code=303)


# --------------------------------------------------------------------------- users (admin)


def _users_page(
    request: Request,
    session: Session,
    user: User,
    *,
    error: str | None = None,
    ok: str = "",
    form: dict[str, str] | None = None,
    status_code: int = 200,
):
    users = list(session.exec(select(User).order_by(User.username)).all())
    tenants = list(session.exec(select(Tenant).order_by(Tenant.name)).all())
    tenant_names = {t.id: t.name for t in tenants}
    return render(
        request,
        "users.html",
        {
            "user": user,
            "users": users,
            "tenants": tenants,
            "tenant_names": tenant_names,
            "error": error,
            "message": USER_OK_MESSAGES.get(ok),
            "roles": ROLES,
            "form": form or {"username": "", "role": "client", "tenant_id": ""},
        },
        status_code=status_code,
    )


@router.get("/admin/users")
def users_page(
    request: Request,
    ok: str = "",
    user: User = Depends(require_role("admin")),
    session: Session = Depends(get_db),
):
    return _users_page(request, session, user, ok=ok)


@router.post("/admin/users")
def users_create(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    role: str = Form(""),
    tenant_id: str = Form(""),
    user: User = Depends(require_role("admin")),
    session: Session = Depends(get_db),
):
    username = username.strip()
    role = role.strip().lower()
    form = {"username": username, "role": role, "tenant_id": (tenant_id or "").strip()}
    error: str | None = None
    tenant_pk: int | None = None

    if not USERNAME_RE.match(username):
        error = "Usuario no válido: de 3 a 50 caracteres (letras, números, '.', '_' o '-')."
    elif role not in ROLES:
        error = "Rol no válido."
    else:
        error = _validate_password(password)
    if error is None and role != "admin":
        tenant_pk = _parse_int(tenant_id)
        if tenant_pk is None or session.get(Tenant, tenant_pk) is None:
            error = "Selecciona un tenant válido para este rol."
    if error is None:
        if session.exec(select(User).where(User.username == username)).first() is not None:
            error = "Ya existe un usuario con ese nombre."
    if error is not None:
        return _users_page(request, session, user, error=error, form=form, status_code=400)

    new_user = User(
        username=username,
        password_hash=hash_password(password),
        role=role,
        tenant_id=None if role == "admin" else tenant_pk,
    )
    session.add(new_user)
    session.commit()
    return RedirectResponse("/admin/users?ok=created", status_code=303)


@router.post("/admin/users/{user_id}/password")
def users_reset_password(
    user_id: int,
    request: Request,
    password: str = Form(""),
    user: User = Depends(require_role("admin")),
    session: Session = Depends(get_db),
):
    target = session.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    error = _validate_password(password)
    if error is not None:
        return _users_page(request, session, user, error=error, status_code=400)
    target.password_hash = hash_password(password)
    session.add(target)
    session.commit()
    return RedirectResponse("/admin/users?ok=password", status_code=303)


@router.post("/admin/users/{user_id}/delete")
def users_delete(
    user_id: int,
    user: User = Depends(require_role("admin")),
    session: Session = Depends(get_db),
):
    if user_id == user.id:
        raise HTTPException(status_code=400, detail="No puedes eliminar tu propio usuario.")
    target = session.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    session.delete(target)
    session.commit()
    return RedirectResponse("/admin/users?ok=deleted", status_code=303)


# --------------------------------------------------------------------------- consultas IA (lenguaje natural)

ASK_OK_MESSAGES = {
    "answered": "Consulta respondida.",
    "queued": "Consulta en cola; la respuesta aparecerá en el historial al terminar.",
}
ASK_HISTORY_LIMIT = 20


def _ask_history(session: Session, user: User) -> list[AiQuery]:
    return list(
        session.exec(
            select(AiQuery)
            .where(AiQuery.user_id == user.id)
            .order_by(AiQuery.created_at.desc(), AiQuery.id.desc())
            .limit(ASK_HISTORY_LIMIT)
        ).all()
    )


def _ask_page(
    request: Request,
    session: Session,
    user: User,
    scope: Scope,
    *,
    error: str | None = None,
    ok: str = "",
    question: str = "",
    job: Any = None,
    status_code: int = 200,
):
    from ai import router as ai_router

    return render(
        request,
        "ask.html",
        {
            "user": user,
            "scope": scope,
            "error": error,
            "message": ASK_OK_MESSAGES.get(ok),
            "question": question,
            "history": _ask_history(session, user),
            "max_length": ai_router.MAX_QUESTION_LENGTH,
            "job": job,
            "reload_url": "/consultas" + scope.qs(),
        },
        status_code=status_code,
    )


@router.get("/consultas")
def ask_page(
    request: Request,
    tenant: str = "",
    zone: str = "",
    ok: str = "",
    job: str = "",
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
):
    scope = _scope(session, user, tenant, zone)
    visible_job = _visible_job(session, user, job, kind="ask")
    return _ask_page(request, session, user, scope, ok=ok, job=visible_job)


@router.post("/consultas")
def ask_submit(
    request: Request,
    question: str = Form(""),
    tenant: str = Form(""),
    zone: str = Form(""),
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
    ch: Any = Depends(get_ch),
):
    scope = _scope(session, user, tenant, zone)
    from ai import router as ai_router

    raw_question = (question or "").strip()
    if not raw_question:
        return _ask_page(request, session, user, scope, error="Escribe una pregunta.", question=raw_question, status_code=400)
    if len(raw_question) > ai_router.MAX_QUESTION_LENGTH:
        return _ask_page(
            request, session, user, scope,
            error=f"La pregunta es demasiado larga (máximo {ai_router.MAX_QUESTION_LENGTH} caracteres).",
            question=raw_question, status_code=400,
        )
    if not scope.zone_ids:
        return _ask_page(request, session, user, scope, error="No hay dominios visibles en tu ámbito.", question=raw_question, status_code=400)
    if ch is None:
        return _ask_page(
            request, session, user, scope,
            error="ClickHouse no disponible: no se pueden consultar los datos para responder.",
            question=raw_question, status_code=503,
        )
    from ai import jobs as ai_jobs

    try:
        queued = ai_jobs.enqueue_job(
            session, kind="ask", target="ask",
            params={
                "question": raw_question, "zone_ids": list(scope.zone_ids),
                "user_id": user.id, "username": user.username,
            },
            requested_by=user.id, username=user.username,
        )
    except Exception as exc:  # noqa: BLE001
        logger.exception("ask_submit: no se pudo encolar")
        return _ask_page(request, session, user, scope, error=f"No se pudo encolar la consulta: {exc}", question=raw_question, status_code=500)
    return RedirectResponse("/consultas" + scope.qs(ok="queued", job=queued.id), status_code=303)


# --------------------------------------------------------------------------- informes (semanal MD/HTML/PDF)

REPORT_OK_MESSAGES = {
    "generated": "Informe generado correctamente.",
}
REPORT_MEDIA_TYPES = {
    "md": "text/markdown; charset=utf-8",
    "html": "text/html; charset=utf-8",
    "pdf": "application/pdf",
}


def _reports_scope(session: Session, user: User, tenant: str | None, zone: str | None) -> tuple[Scope, str, str]:
    """(scope, scope_key, etiqueta) para los informes del ámbito actual.

    Admin sin filtros ve el informe global (sin sufijo); el resto (analyst,
    client o admin con tenant/dominio seleccionado) usa un sufijo hash de sus
    zonas para que los ficheros no se mezclen entre ámbitos.
    """
    scope = _scope(session, user, tenant, zone)
    unfiltered_admin = user.role == "admin" and scope.selected_tenant is None and scope.selected_zone is None
    if unfiltered_admin:
        return scope, "", "todos los dominios"
    key = weekly_reports.scope_key_for_zones(scope.zone_ids)
    if scope.selected_zone is not None:
        label = f"dominio {scope.selected_zone.domain}"
    elif scope.selected_tenant is not None:
        label = f"tenant {scope.selected_tenant.name}"
    elif user.role != "admin" and len(scope.tenants) == 1:
        label = f"tenant {scope.tenants[0].name}"
    else:
        label = f"ámbito restringido ({len(scope.zone_ids)} dominios)"
    return scope, key, label


def _reports_page(
    request: Request,
    session: Session,
    user: User,
    scope: Scope,
    scope_key: str,
    scope_label: str,
    *,
    error: str | None = None,
    ok: str = "",
    form_start: str = "",
    form_end: str = "",
    status_code: int = 200,
):
    default_start, default_end = weekly_reports.default_week()
    reports = weekly_reports.list_reports(weekly_reports.default_out_dir(), scope_key)
    return render(
        request,
        "reports.html",
        {
            "user": user,
            "scope": scope,
            "message": REPORT_OK_MESSAGES.get(ok),
            "error": error,
            "form_start": form_start or default_start.isoformat(),
            "form_end": form_end or default_end.isoformat(),
            "reports": reports,
            "scope_key": scope_key,
            "scope_label": scope_label,
            "max_range_days": weekly_reports.MAX_RANGE_DAYS,
        },
        status_code=status_code,
    )


@router.get("/reports")
def reports_page(
    request: Request,
    tenant: str = "",
    zone: str = "",
    ok: str = "",
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
):
    scope, key, label = _reports_scope(session, user, tenant, zone)
    return _reports_page(request, session, user, scope, key, label, ok=ok)


@router.post("/reports/generate")
def reports_generate(
    request: Request,
    start: str = Form(""),
    end: str = Form(""),
    tenant: str = Form(""),
    zone: str = Form(""),
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
    ch: Any = Depends(get_ch),
):
    scope, key, label = _reports_scope(session, user, tenant, zone)
    default_start, default_end = weekly_reports.default_week()
    start_raw, end_raw = (start or "").strip(), (end or "").strip()
    week_start, err_start = _parse_date(start_raw, default_start)
    week_end, err_end = _parse_date(end_raw, default_end)
    errors = [e for e in (err_start, err_end) if e]
    if not errors:
        if week_start > week_end:
            errors.append("La fecha de inicio no puede ser posterior a la de fin.")
        elif (week_end - week_start).days + 1 > weekly_reports.MAX_RANGE_DAYS:
            errors.append(f"El rango máximo de un informe es de {weekly_reports.MAX_RANGE_DAYS} días.")

    def _fail(message: str, status_code: int):
        return _reports_page(
            request, session, user, scope, key, label,
            error=message, form_start=start_raw, form_end=end_raw, status_code=status_code,
        )

    if errors:
        return _fail(" ".join(errors), 400)
    if ch is None:
        return _fail("ClickHouse no disponible: no se puede generar el informe.", 503)
    if not scope.zone_ids:
        return _fail("No hay dominios visibles en tu ámbito para generar el informe.", 400)
    try:
        weekly_reports.generate_weekly_report(
            week_start,
            week_end,
            zone_ids=scope.zone_ids,
            scope_key=key,
            scope_label=label,
            session=session,
            ch=ch,
        )
    except weekly_reports.ReportError as exc:
        logger.warning("reports_generate: %s", exc)
        return _fail(f"No se ha podido generar el informe: {exc}", 502)
    except Exception:  # noqa: BLE001
        logger.exception("reports_generate: error inesperado")
        return _fail("No se ha podido generar el informe (error inesperado).", 500)
    return RedirectResponse("/reports" + scope.qs(ok="generated"), status_code=303)


@router.get("/reports/files/{filename}")
def reports_download(
    filename: str,
    tenant: str = "",
    zone: str = "",
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
):
    out_dir = weekly_reports.default_out_dir()
    path, file_scope = weekly_reports.resolve_report_file(filename, out_dir)
    if path is None:
        raise HTTPException(status_code=404, detail="Informe no encontrado")
    if user.role != "admin":
        # Los no-admin solo descargan informes de su ámbito (mismo scope_key)
        _scope_obj, expected_key, _label = _reports_scope(session, user, tenant or None, zone or None)
        if file_scope != expected_key:
            raise HTTPException(status_code=404, detail="Informe no encontrado")
    ext = filename.rsplit(".", 1)[-1].lower()
    return FileResponse(
        path,
        filename=filename,
        media_type=REPORT_MEDIA_TYPES.get(ext, "application/octet-stream"),
    )


# --------------------------------------------------------------------------- sistema (admin)


@router.get("/admin/system")
def admin_system(
    request: Request,
    user: User = Depends(require_role("admin")),
    ch: Any = Depends(get_ch),
):
    info = sysinfo.collect_disk_info(ch)
    return render(request, "system.html", {"user": user, "info": info})


# --------------------------------------------------------------------------- actualizaciones (admin)

UPDATE_UNIT = "siem-update.service"
UPDATE_OK_MESSAGES = {
    "checked": "Comprobación de actualizaciones realizada.",
    "requested": "Actualización programada. El servicio se reiniciará en unos segundos; esta página se recargará sola.",
    "restore": "Restauración programada. El servicio se reiniciará en unos segundos; esta página se recargará sola.",
}


def _launch_update_unit() -> tuple[bool, str]:
    """Arranca siem-update.service sin esperar a que termine (lo llama la consola)."""
    try:
        res = subprocess.run(
            ["systemctl", "start", "--no-block", UPDATE_UNIT],
            capture_output=True,
            text=True,
            timeout=20,
        )
    except Exception as exc:  # systemd no disponible (dev) o timeout
        return False, str(exc)
    if res.returncode != 0:
        return False, (res.stderr or res.stdout or f"systemctl salió con {res.returncode}").strip()
    return True, ""


def _updates_page(
    request: Request,
    user: User,
    *,
    error: str | None = None,
    ok: str = "",
    status_code: int = 200,
):
    paths = updater.updater_paths()
    latest = updater.read_latest_release(paths)
    version = current_version()
    status = updater.read_status(paths)
    return render(
        request,
        "updates.html",
        {
            "user": user,
            "version": version,
            "latest": latest,
            "update_available": bool(latest and is_newer(latest.get("version"), version)),
            "status": status,
            "running": bool(status.get("running")),
            "backups": updater.list_backups(paths),
            "history": list(reversed(updater.read_history(paths, limit=10))),
            "log_tail": updater.read_log_tail(paths, lines=40),
            "error": error,
            "message": UPDATE_OK_MESSAGES.get(ok),
            "unit": UPDATE_UNIT,
            "keep_backups": updater.KEEP_BACKUPS,
        },
        status_code=status_code,
    )


@router.get("/admin/updates")
def updates_page(
    request: Request,
    ok: str = "",
    user: User = Depends(require_role("admin")),
):
    return _updates_page(request, user, ok=ok)


@router.post("/admin/updates/check")
def updates_check(
    request: Request,
    user: User = Depends(require_role("admin")),
):
    paths = updater.updater_paths()
    try:
        updater.fetch_latest_release(base_dir=paths.base_dir, force=True)
    except Exception as exc:  # noqa: BLE001 - red, rate limit, tag raro...
        logger.exception("updates: error consultando GitHub")
        return _updates_page(request, user, error=f"No se pudo consultar GitHub: {exc}", status_code=502)
    return RedirectResponse("/admin/updates?ok=checked", status_code=303)


@router.post("/admin/updates/apply")
def updates_apply(
    request: Request,
    tag: str = Form(""),
    user: User = Depends(require_role("admin")),
):
    paths = updater.updater_paths()
    if updater.is_running(paths):
        return _updates_page(request, user, error="Ya hay una actualización o restauración en curso.", status_code=409)
    tag = (tag or "").strip()
    if not tag:
        try:
            tag = updater.fetch_latest_release(base_dir=paths.base_dir)["tag"]
        except Exception as exc:  # noqa: BLE001
            logger.exception("updates: error consultando GitHub")
            return _updates_page(request, user, error=f"No se pudo consultar GitHub: {exc}", status_code=502)
    current = current_version()
    if not updater.TAG_RE.match(tag) or not normalize_version(tag):
        return _updates_page(request, user, error="Tag de versión no válido.", status_code=400)
    if not is_newer(tag, current):
        return _updates_page(
            request, user, error=f"La versión {tag} no es más nueva que la instalada ({current}).", status_code=400
        )
    updater.write_request(
        paths,
        {
            "action": "update",
            "tag": tag,
            "requested_by": user.username,
            "requested_at": iso_z(utcnow()),
        },
    )
    ok, err = _launch_update_unit()
    if not ok:
        try:
            paths.request_file.unlink()
        except OSError:
            pass
        return _updates_page(request, user, error=f"No se pudo arrancar {UPDATE_UNIT}: {err}", status_code=503)
    return RedirectResponse("/admin/updates?ok=requested", status_code=303)


@router.post("/admin/updates/restore")
def updates_restore(
    request: Request,
    backup_id: str = Form(""),
    restore_db: str = Form(""),
    user: User = Depends(require_role("admin")),
):
    paths = updater.updater_paths()
    if updater.is_running(paths):
        return _updates_page(request, user, error="Ya hay una actualización o restauración en curso.", status_code=409)
    backup = next((b for b in updater.list_backups(paths) if b.get("id") == backup_id), None)
    if backup is None:
        return _updates_page(request, user, error="Backup no encontrado.", status_code=400)
    want_db = (restore_db or "").strip().lower() in ("1", "true", "on", "yes")
    if want_db and not backup.get("has_db"):
        return _updates_page(request, user, error="Ese backup no incluye base de datos.", status_code=400)
    updater.write_request(
        paths,
        {
            "action": "restore",
            "backup_id": backup_id,
            "restore_db": want_db,
            "requested_by": user.username,
            "requested_at": iso_z(utcnow()),
        },
    )
    ok, err = _launch_update_unit()
    if not ok:
        try:
            paths.request_file.unlink()
        except OSError:
            pass
        return _updates_page(request, user, error=f"No se pudo arrancar {UPDATE_UNIT}: {err}", status_code=503)
    return RedirectResponse("/admin/updates?ok=restore", status_code=303)


@router.get("/admin/updates/status")
def updates_status(
    user: User = Depends(require_role("admin")),
):
    paths = updater.updater_paths()
    status = updater.read_status(paths)
    return {
        "status": status,
        "running": bool(status.get("running")),
        "version": current_version(),
        "log_tail": updater.read_log_tail(paths, lines=40),
    }
