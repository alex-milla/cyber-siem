"""Panel Admin → Logs: accesos HTTP, errores de la aplicación y fallos de IA."""
from __future__ import annotations

import json
import math
from datetime import timedelta
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Request
from sqlmodel import Session, func, select

from app.auth import require_role
from app.deps import get_db
from app.models import AccessLog, AppError, LlmCallLog, LlmJob, User
from app.templating import render
from app.timeutils import utcnow

router = APIRouter()

TABS = [
    ("access", "Accesos"),
    ("errors", "Errores de la aplicación"),
    ("ai_jobs", "Trabajos IA fallidos"),
    ("ai_calls", "Llamadas IA fallidas"),
]
TAB_KEYS = {k for k, _ in TABS}
RANGE_DAYS = (1, 7, 30, 90)
PAGE_SIZE = 50
JOB_KINDS = ("analyze_campaign", "run_agent", "campaign_chat", "ask")


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _safe_seed(value: Any, default: int = 1, maximum: int = 100000) -> int:
    n = _as_int(value, default)
    return max(1, min(maximum, n))


def _status_class(code: int) -> str:
    if code >= 500:
        return "5"
    if code >= 400:
        return "4"
    if code >= 300:
        return "3"
    return "2"


def _parse_json(raw: Any) -> dict[str, Any]:
    try:
        data = json.loads(raw or "{}")
        return data if isinstance(data, dict) else {}
    except (TypeError, ValueError):
        return {}


@router.get("/admin/logs")
def admin_logs_page(
    request: Request,
    tab: str = "access",
    range_days: str = "7",
    method: str = "",
    status_class: str = "",
    user: str = "",
    q: str = "",
    kind: str = "",
    task: str = "",
    profile: str = "",
    page: str = "1",
    user_dep: User = Depends(require_role("admin")),
    session: Session = Depends(get_db),
):
    tab = tab if tab in TAB_KEYS else "access"
    days = _safe_seed(range_days, 7, 90)
    if days not in RANGE_DAYS:
        days = 7 if days < 30 else (30 if days < 90 else 90)
    since = utcnow() - timedelta(days=days)
    method_f = (method or "").strip().upper()
    status_f = (status_class or "").strip()[:1]
    if status_f not in ("2", "3", "4", "5"):
        status_f = ""
    user_f = (user or "").strip()[:80]
    q_f = (q or "").strip()[:200]
    kind_f = (kind or "").strip() if kind in JOB_KINDS else ""
    task_f = (task or "").strip()[:120]
    profile_f = (profile or "").strip()[:120]
    page_n = _safe_seed(page, 1, 100000)

    def make_url(target_tab: str, target_page: int = 1, **extra: Any) -> str:
        params: dict[str, Any] = {"tab": target_tab, "range_days": days, "page": target_page}
        if target_tab == "access":
            if method_f:
                params["method"] = method_f
            if status_f:
                params["status_class"] = status_f
            if user_f:
                params["user"] = user_f
            if q_f:
                params["q"] = q_f
        elif target_tab == "ai_jobs":
            if kind_f:
                params["kind"] = kind_f
            if user_f:
                params["user"] = user_f
            if q_f:
                params["q"] = q_f
        elif target_tab == "ai_calls":
            if task_f:
                params["task"] = task_f
            if profile_f:
                params["profile"] = profile_f
            if q_f:
                params["q"] = q_f
        params.update(extra)
        return "/admin/logs?" + urlencode(params)

    # ------------------------------------------------------------------ resumen 24 h
    last24 = utcnow() - timedelta(hours=24)
    summary: dict[str, int] = {"requests": 0, "errors4xx": 0, "errors5xx": 0, "ai_jobs_failed": 0, "ai_calls_failed": 0}
    try:
        summary["requests"] = int(session.exec(
            select(func.count()).select_from(AccessLog).where(AccessLog.created_at >= last24)
        ).one() or 0)
        summary["errors4xx"] = int(session.exec(
            select(func.count()).select_from(AccessLog)
            .where(AccessLog.created_at >= last24, AccessLog.status_code >= 400, AccessLog.status_code < 500)
        ).one() or 0)
        summary["errors5xx"] = int(session.exec(
            select(func.count()).select_from(AccessLog)
            .where(AccessLog.created_at >= last24, AccessLog.status_code >= 500)
        ).one() or 0)
        summary["ai_jobs_failed"] = int(session.exec(
            select(func.count()).select_from(LlmJob)
            .where(LlmJob.created_at >= last24, LlmJob.status.in_(("failed", "cancelled")))
        ).one() or 0)
        summary["ai_calls_failed"] = int(session.exec(
            select(func.count()).select_from(LlmCallLog)
            .where(LlmCallLog.created_at >= last24, LlmCallLog.ok == False)  # noqa: E712
        ).one() or 0)
    except Exception:  # noqa: BLE001 - tablas aún no migradas: resumen a cero
        pass

    tabs = [{"key": k, "label": label, "url": make_url(k), "active": k == tab} for k, label in TABS]

    rows: list[dict[str, Any]] = []
    total = 0
    if tab == "access":
        conds = [AccessLog.created_at >= since]
        if method_f:
            conds.append(AccessLog.method == method_f)
        if status_f:
            n = int(status_f) * 100
            conds.extend([AccessLog.status_code >= n, AccessLog.status_code < n + 100])
        if user_f:
            conds.append(AccessLog.username.ilike(f"%{user_f}%"))
        if q_f:
            conds.append(AccessLog.path.ilike(f"%{q_f}%"))
        total = int(session.exec(select(func.count()).select_from(AccessLog).where(*conds)).one() or 0)
        items = session.exec(
            select(AccessLog).where(*conds).order_by(AccessLog.id.desc())
            .offset((page_n - 1) * PAGE_SIZE).limit(PAGE_SIZE)
        ).all()
        rows = [{
            "id": a.id, "created_at": a.created_at, "method": a.method, "path": a.path,
            "status_code": a.status_code, "status_class": _status_class(a.status_code),
            "duration_ms": a.duration_ms, "username": a.username, "role": a.role,
            "client_ip": a.client_ip, "user_agent": a.user_agent,
        } for a in items]
    elif tab == "errors":
        conds = [AppError.created_at >= since]
        if user_f:
            conds.append(AppError.username.ilike(f"%{user_f}%"))
        if q_f:
            conds.append(AppError.path.ilike(f"%{q_f}%"))
        total = int(session.exec(select(func.count()).select_from(AppError).where(*conds)).one() or 0)
        items = session.exec(
            select(AppError).where(*conds).order_by(AppError.id.desc())
            .offset((page_n - 1) * PAGE_SIZE).limit(PAGE_SIZE)
        ).all()
        rows = [{
            "id": e.id, "created_at": e.created_at, "level": e.level, "method": e.method,
            "path": e.path, "status_code": e.status_code, "username": e.username,
            "client_ip": e.client_ip, "message": e.message, "traceback": e.traceback,
            "context": _parse_json(e.context_json),
        } for e in items]
    elif tab == "ai_jobs":
        conds = [LlmJob.created_at >= since, LlmJob.status.in_(("failed", "cancelled"))]
        if kind_f:
            conds.append(LlmJob.kind == kind_f)
        if user_f:
            conds.append(LlmJob.requested_username.ilike(f"%{user_f}%"))
        if q_f:
            conds.append(LlmJob.target.ilike(f"%{q_f}%"))
        total = int(session.exec(select(func.count()).select_from(LlmJob).where(*conds)).one() or 0)
        items = session.exec(
            select(LlmJob).where(*conds).order_by(LlmJob.id.desc())
            .offset((page_n - 1) * PAGE_SIZE).limit(PAGE_SIZE)
        ).all()
        out: list[dict[str, Any]] = []
        for j in items:
            result = _parse_json(j.result_json)
            duration_ms = None
            try:
                if j.created_at is not None:
                    end = j.finished_at or utcnow()
                    duration_ms = max(0, int((end - j.created_at).total_seconds() * 1000))
            except Exception:  # noqa: BLE001
                duration_ms = None
            target_url = ""
            if j.target and j.kind in ("analyze_campaign", "run_agent", "campaign_chat"):
                target_url = f"/campaigns/{j.target}"
            out.append({
                "id": j.id, "created_at": j.created_at, "kind": j.kind, "status": j.status,
                "phase": j.phase, "progress": j.progress, "target": j.target,
                "target_url": target_url, "username": j.requested_username, "error": j.error or "",
                "warnings": result.get("warnings") or [],
                "extractor_status": result.get("extractor_status", ""),
                "osint_status": result.get("osint_status", ""),
                "duration_ms": duration_ms,
            })
        rows = out
    else:  # ai_calls
        conds = [LlmCallLog.created_at >= since, LlmCallLog.ok == False]  # noqa: E712
        if task_f:
            conds.append(LlmCallLog.task.ilike(f"%{task_f}%"))
        if profile_f:
            conds.append(LlmCallLog.profile.ilike(f"%{profile_f}%"))
        if q_f:
            conds.append(LlmCallLog.error.ilike(f"%{q_f}%"))
        total = int(session.exec(select(func.count()).select_from(LlmCallLog).where(*conds)).one() or 0)
        items = session.exec(
            select(LlmCallLog).where(*conds).order_by(LlmCallLog.id.desc())
            .offset((page_n - 1) * PAGE_SIZE).limit(PAGE_SIZE)
        ).all()
        rows = [{
            "id": c.id, "created_at": c.created_at, "task": c.task, "profile": c.profile,
            "provider": c.provider, "model": c.model, "ms": c.ms,
            "prompt_tokens_est": c.prompt_tokens_est, "max_tokens": c.max_tokens,
            "repair_attempts": c.repair_attempts, "error": c.error or "",
        } for c in items]

    pages = max(1, math.ceil(total / PAGE_SIZE))
    page_n = max(1, min(page_n, pages))
    prev_url = make_url(tab, page_n - 1) if page_n > 1 else ""
    next_url = make_url(tab, page_n + 1) if page_n < pages else ""

    return render(
        request,
        "admin_logs.html",
        {
            "user": user_dep,
            "tab": tab,
            "tabs": tabs,
            "days": days,
            "range_days": [(d, f"{d} día" if d == 1 else f"{d} días") for d in RANGE_DAYS],
            "summary": summary,
            "rows": rows,
            "total": total,
            "page": page_n,
            "pages": pages,
            "prev_url": prev_url,
            "next_url": next_url,
            "method_f": method_f, "status_f": status_f, "user_f": user_f, "q_f": q_f,
            "kind_f": kind_f, "task_f": task_f, "profile_f": profile_f,
            "job_kinds": JOB_KINDS,
            "base_url": make_url(tab, page_n),
        },
    )
