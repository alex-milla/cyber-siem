"""Panel Admin → Ajustes: parámetros de ingesta Cloudflare, detección e informes.

Los ajustes se guardan como overrides en SQLite (`app_setting`) sobre
`config/config.yaml`. Al guardar, el intervalo del poller se aplica al timer
systemd (`siem-poller.timer.d/override.conf` + daemon-reload + restart).
"""
from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlmodel import Session

from app import settings as app_settings
from app.auth import require_role
from app.deps import get_db
from app.models import User
from app.templating import render

logger = logging.getLogger("siem.web")

router = APIRouter()

OK_MESSAGES = {
    "saved": "Ajustes guardados correctamente. Los parámetros de ingesta, detección e informes se aplican en la siguiente pasada.",
}


def _render_page(
    request: Request,
    session: Session,
    user: User,
    *,
    ok: str = "",
    errors: list[str] | None = None,
    submitted: dict[str, Any] | None = None,
    timer_warning: str | None = None,
    status_code: int = 200,
):
    effective = app_settings.effective_settings(session)
    raw_overrides = app_settings.load_overrides(session)
    order: list[str] = []
    for spec in app_settings.SPECS:
        if spec.section not in order:
            order.append(spec.section)
    sections: list[dict[str, Any]] = []
    for section in order:
        items: list[dict[str, Any]] = []
        for spec in app_settings.SPECS:
            if spec.section != section:
                continue
            if submitted is not None and spec.key in submitted:
                value: Any = submitted[spec.key]
                if spec.kind in ("list", "regex_list") and isinstance(value, str):
                    value = app_settings._lines(value)
            else:
                value = effective.get(spec.key, spec.default)
            items.append({
                "key": spec.key,
                "kind": spec.kind,
                "label": spec.label,
                "help": spec.help,
                "minimum": spec.minimum,
                "maximum": spec.maximum,
                "default": spec.default,
                "value": value,
                "overridden": spec.key in raw_overrides,
            })
        sections.append({
            "name": section,
            "label": app_settings.SECTION_LABELS.get(section, section),
            "fields": items,
        })
    return render(
        request,
        "admin_settings.html",
        {
            "user": user,
            "sections": sections,
            "message": OK_MESSAGES.get(ok),
            "errors": errors or [],
            "timer_warning": timer_warning,
            "timers": app_settings.timer_status(),
        },
        status_code=status_code,
    )


@router.get("/admin/settings")
def admin_settings_page(
    request: Request,
    ok: str = "",
    user: User = Depends(require_role("admin")),
    session: Session = Depends(get_db),
):
    return _render_page(request, session, user, ok=ok)


@router.post("/admin/settings")
async def admin_settings_save(
    request: Request,
    user: User = Depends(require_role("admin")),
    session: Session = Depends(get_db),
):
    form = await request.form()
    submitted: dict[str, Any] = {}
    for spec in app_settings.SPECS:
        if spec.kind == "bool":
            submitted[spec.key] = "1" if form.get(spec.key) is not None else "0"
        else:
            submitted[spec.key] = str(form.get(spec.key, ""))
    errors = app_settings.save_settings(session, submitted)
    if errors:
        return _render_page(request, session, user, errors=errors, submitted=submitted, status_code=400)
    applied, err = app_settings.apply_poller_timer(session)
    if not applied:
        logger.warning("admin_settings: no se pudo aplicar el timer del poller: %s", err)
        return _render_page(
            request, session, user,
            timer_warning=f"Ajustes guardados, pero no se pudo aplicar el programador del poller: {err}",
        )
    return RedirectResponse("/admin/settings?ok=saved", status_code=303)
