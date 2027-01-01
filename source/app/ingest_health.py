"""Salud de ingesta a partir de `poll_run` (sin consultar Cloudflare ni ClickHouse)."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlmodel import select

from app.models import PollRun, Zone
from app.timeutils import ensure_utc

STALE_AFTER_HOURS = 3.0


def _zone_ids(zone_ids: list[str] | None) -> set[str] | None:
    return {str(z) for z in zone_ids} if zone_ids is not None else None


def recent_alerts(
    session: Any,
    zone_ids: list[str] | None,
    now: datetime,
    *,
    hours: int = 24,
    limit: int = 50,
) -> list[PollRun]:
    """Pasadas con hueco, truncamiento o fallo del agregado HTTP en las últimas horas."""
    now = ensure_utc(now)
    since = now - timedelta(hours=int(hours))
    wanted = _zone_ids(zone_ids)
    rows = session.exec(
        select(PollRun)
        .where(PollRun.started_at >= since)
        .where(
            (PollRun.gap_detected == True)  # noqa: E712
            | (PollRun.truncated == True)  # noqa: E712
            | ((PollRun.kind == "http_agg") & (PollRun.error != None))  # noqa: E711
        )
        .order_by(PollRun.started_at.desc())
        .limit(int(limit))
    ).all()
    if wanted is not None:
        rows = [r for r in rows if r.zone_id in wanted]
    return list(rows)


def zone_health(
    session: Any,
    now: datetime,
    *,
    zone_ids: list[str] | None = None,
    stale_hours: float = STALE_AFTER_HOURS,
) -> list[dict[str, Any]]:
    """Última pasada y última pasada correcta por zona, con aviso de retraso >3 h."""
    now = ensure_utc(now)
    wanted = _zone_ids(zone_ids)
    zones = session.exec(select(Zone).order_by(Zone.domain)).all()
    if wanted is not None:
        zones = [z for z in zones if z.cf_zone_id in wanted]
    runs = session.exec(select(PollRun).order_by(PollRun.started_at.desc()).limit(2000)).all()
    latest_by_zone: dict[str, PollRun] = {}
    good_by_zone: dict[str, PollRun] = {}
    latest_http_by_zone: dict[str, PollRun] = {}
    for run in runs:
        if run.kind == "http_agg":
            if run.zone_id not in latest_http_by_zone:
                latest_http_by_zone[run.zone_id] = run
            continue
        if run.zone_id not in latest_by_zone:
            latest_by_zone[run.zone_id] = run
        if (
            run.zone_id not in good_by_zone
            and run.kind == "poll"
            and not run.truncated
            and not run.error
            and run.finished_at is not None
        ):
            good_by_zone[run.zone_id] = run
    out: list[dict[str, Any]] = []
    for zone in zones:
        last = latest_by_zone.get(zone.cf_zone_id)
        good = good_by_zone.get(zone.cf_zone_id)
        reference = good.finished_at if good is not None else None
        age_minutes: int | None = None
        if reference is not None:
            age_minutes = max(0, int((now - ensure_utc(reference)).total_seconds() // 60))
        stale = bool(zone.active) and (
            age_minutes is None or age_minutes > int(stale_hours * 60)
        )
        try:
            details = json.loads(last.details_json or "{}") if last is not None else {}
        except (TypeError, ValueError):
            details = {}
        out.append({
            "zone_id": zone.cf_zone_id,
            "domain": zone.domain,
            "active": bool(zone.active),
            "last": last,
            "last_good": good,
            "last_http": latest_http_by_zone.get(zone.cf_zone_id),
            "age_minutes": age_minutes,
            "stale": stale,
            "warnings": details.get("warnings") if isinstance(details, dict) else [],
        })
    return out
