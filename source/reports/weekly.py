"""Informe semanal SIEM-LXC (Markdown + HTML + PDF opcional con weasyprint).

Genera, para un rango de días UTC (por defecto los 7 días completos anteriores
a hoy) y para las zonas del ámbito indicado:
  1. Agregados por dominio (`siem.daily_stats FINAL` + top IPs/ASN/paths de `siem.events`).
  2. Campañas confirmadas del periodo con su último análisis IA.
  3. Markdown (`reports/templates/weekly.md.j2`) y HTML imprimible (`weekly.html.j2`).
  4. PDF con weasyprint si está disponible (en el LXC sí; si no, se avisa y se
     generan igualmente MD y HTML).
  5. Guardado en `reports/out/` (o `SIEM_REPORTS_OUT`).

Los informes con ámbito (analyst/client o admin con tenant/dominio filtrado)
se guardan con un sufijo hash de sus zonas (`-<8 hex>`) y solo son visibles
para ese ámbito; los globales de admin no llevan sufijo.

Uso manual: `python -m reports.weekly [--start AAAA-MM-DD --end AAAA-MM-DD]`.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
from datetime import date, datetime, time as dtime, timedelta, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlmodel import select

from app.timeutils import ch_param, ensure_utc, iso_z, utcnow
from config_loader import BASE_DIR

logger = logging.getLogger("siem.reports")

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
DEFAULT_OUT_DIR = Path(__file__).resolve().parent / "out"
MAX_RANGE_DAYS = 31
SCOPE_KEY_RE = re.compile(r"^[0-9a-f]{8}$")
REPORT_FILE_RE = re.compile(
    r"^weekly-(?P<start>\d{4}-\d{2}-\d{2})_(?P<end>\d{4}-\d{2}-\d{2})(?:-(?P<scope>[0-9a-f]{8}))?\.(?P<ext>md|html|pdf)$"
)

DAILY_STATS_SQL = """
SELECT zone_id,
       sum(requests) AS requests,
       sum(blocked) AS blocked,
       sum(unique_ips) AS unique_ips,
       sum(threats) AS threats
FROM siem.daily_stats FINAL
WHERE day >= {day_from:Date}
  AND day <= {day_to:Date}
  AND zone_id IN {zones:Array(String)}
GROUP BY zone_id
"""

TOP_IPS_SQL = """
SELECT zone_id, client_ip, count() AS n
FROM siem.events
WHERE datetime >= {ts_from:DateTime64(3,'UTC')}
  AND datetime < {ts_to:DateTime64(3,'UTC')}
  AND zone_id IN {zones:Array(String)}
GROUP BY zone_id, client_ip
ORDER BY zone_id ASC, n DESC
LIMIT 5 BY zone_id
"""

TOP_ASNS_SQL = """
SELECT zone_id, asn, any(asn_name) AS name, count() AS n
FROM siem.events
WHERE datetime >= {ts_from:DateTime64(3,'UTC')}
  AND datetime < {ts_to:DateTime64(3,'UTC')}
  AND zone_id IN {zones:Array(String)}
  AND asn != 0
GROUP BY zone_id, asn
ORDER BY zone_id ASC, n DESC
LIMIT 5 BY zone_id
"""

TOP_PATHS_SQL = """
SELECT zone_id, path, count() AS n
FROM siem.events
WHERE datetime >= {ts_from:DateTime64(3,'UTC')}
  AND datetime < {ts_to:DateTime64(3,'UTC')}
  AND zone_id IN {zones:Array(String)}
  AND path != ''
GROUP BY zone_id, path
ORDER BY zone_id ASC, n DESC
LIMIT 5 BY zone_id
"""


AI_SUMMARY_TASK = "resumen_informe"
AI_SUMMARY_SYSTEM_PROMPT = """Eres un analista de ciberseguridad blue team senior. Recibirás un JSON con los
datos agregados de la semana de un SIEM (totales, dominios, top ASN/paths y
campañas confirmadas con su análisis). Redacta el resumen ejecutivo del informe
semanal:

- Entre 3 y 5 viñetas en español, claras y concretas (máximo ~180 palabras).
- Usa SOLO los datos del JSON; no inventes cifras ni hechos.
- Destaca volumen/bloqueos, dominios más afectados, campañas confirmadas y su
  veredicto, y riesgos o acciones si los datos lo justifican. Si no hay campañas
  confirmadas o faltan datos, dilo.
- Formato Markdown básico: viñetas, **negrita** y `código`. Sin tablas ni
  encabezados propios."""


class ReportError(RuntimeError):
    """No se puede generar el informe (fechas, ámbito, ClickHouse...)."""


def _default_ai_summary_enabled() -> bool:
    """Resumen IA activado salvo SIEM_REPORTS_AI=0 o reports.ai_summary=false en config.yaml."""
    raw = (os.environ.get("SIEM_REPORTS_AI") or "").strip().lower()
    if raw in ("0", "false", "no", "off"):
        return False
    if raw in ("1", "true", "yes", "on"):
        return True
    try:
        from config_loader import load_config

        cfg = load_config()
        try:
            from app import settings as app_settings

            cfg = app_settings.apply_overrides(cfg)
        except Exception:  # noqa: BLE001
            pass
        return bool(((cfg.get("reports") or {}).get("ai_summary", True)))
    except Exception:  # noqa: BLE001
        return True


def _build_ai_input(week_start: date, week_end: date, data: dict[str, Any], scope_label: str) -> dict[str, Any]:
    return {
        "periodo": f"{week_start.isoformat()} a {week_end.isoformat()} UTC",
        "ambito": scope_label,
        "totales": data["totals"],
        "dominios": [
            {
                "dominio": z["domain"],
                "tenant": z["tenant"],
                "peticiones": z["requests"],
                "bloqueos": z["blocked"],
                "ips_unicas": z["unique_ips"],
                "eventos_firewall": z["threats"],
                "campanas": z["campaigns"],
                "confirmadas": z["confirmed"],
                "top_asn": z["top_asns"][:3],
                "top_paths": [p["path"] for p in z["top_paths"][:3]],
            }
            for z in data["zones"]
        ],
        "campanas_confirmadas": [
            {
                "id": c["id"],
                "dominio": c["zone"],
                "severidad": c["severity"],
                "eventos": c["event_count"],
                "regla": c["rule_name"],
                "veredicto": (c["analysis"] or {}).get("verdict"),
                "confianza": (c["analysis"] or {}).get("confidence"),
                "riesgo_fp": (c["analysis"] or {}).get("false_positive_risk"),
                "mitre": (c["analysis"] or {}).get("mitre_attack", []),
            }
            for c in data["confirmed_campaigns"]
        ],
    }


def run_ai_summary(
    week_start: date,
    week_end: date,
    data: dict[str, Any],
    *,
    scope_label: str = "",
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Resumen ejecutivo IA del informe (tarea `resumen_informe`). Nunca lanza: si falla devuelve error."""
    ai_input = _build_ai_input(week_start, week_end, data, scope_label)
    payload = json.dumps(ai_input, ensure_ascii=False)
    parts = [
        json.dumps({k: ai_input[k] for k in ("periodo", "ambito", "totales", "dominios")}, ensure_ascii=False),
        json.dumps({"periodo": ai_input["periodo"], "campanas_confirmadas": ai_input["campanas_confirmadas"]}, ensure_ascii=False),
    ]
    try:
        from ai import router as ai_router

        result = ai_router.run_text_task(
            AI_SUMMARY_TASK, AI_SUMMARY_SYSTEM_PROMPT, payload, config=config,
            parts=parts,
            part_header="PARTE {i}/{n} del resumen semanal del SIEM (JSON). Extrae solo lo relevante de esta parte para el resumen ejecutivo.",
        )
        text = str(result["text"])
        html: Any = ""
        try:
            from markupsafe import Markup

            from app.templating import render_markdown_safe

            html = Markup(str(render_markdown_safe(text)))
        except Exception:  # pragma: no cover
            html = ""
        return {"text": text, "html": html, "provider": result["provider"], "model": result["model"], "error": None}
    except Exception as exc:  # noqa: BLE001 - el informe se genera igual sin resumen IA
        logger.warning("informe semanal: resumen IA no disponible: %s", exc)
        return {"text": "", "html": "", "provider": None, "model": None, "error": f"{type(exc).__name__}: {exc}"[:300]}


# --------------------------------------------------------------------------- rutas / nombres


def default_out_dir() -> Path:
    override = (os.environ.get("SIEM_REPORTS_OUT") or "").strip()
    return Path(override) if override else DEFAULT_OUT_DIR


def default_week(today: date | None = None) -> tuple[date, date]:
    """Última semana completa: de hace 7 días a ayer (ambos inclusive, UTC)."""
    today = today or utcnow().date()
    week_end = today - timedelta(days=1)
    week_start = week_end - timedelta(days=6)
    return week_start, week_end


def report_base(week_start: date, week_end: date, scope_key: str = "") -> str:
    base = f"weekly-{week_start.isoformat()}_{week_end.isoformat()}"
    if scope_key:
        base = f"{base}-{scope_key}"
    return base


def _validate_range(week_start: date, week_end: date) -> None:
    if week_start > week_end:
        raise ReportError("La fecha de inicio no puede ser posterior a la de fin.")
    if (week_end - week_start).days + 1 > MAX_RANGE_DAYS:
        raise ReportError(f"El rango máximo de un informe es de {MAX_RANGE_DAYS} días.")


def _validate_scope_key(scope_key: str | None) -> str:
    key = (scope_key or "").strip()
    if key and not SCOPE_KEY_RE.match(key):
        raise ReportError("Identificador de ámbito no válido para el informe.")
    return key


# --------------------------------------------------------------------------- datos


def _query_rows(ch: Any, sql: str, params: dict[str, Any]) -> list[Any]:
    return ch.query(sql, parameters=params).result_rows or []


def _collect_report_data(
    week_start: date,
    week_end: date,
    zone_ids: list[str] | None,
    session: Any,
    ch: Any,
) -> dict[str, Any]:
    """Reúne agregados por dominio y campañas confirmadas del periodo."""
    from app.models import AiAnalysis, Campaign, Tenant, Zone

    since = datetime.combine(week_start, dtime.min, tzinfo=timezone.utc)
    until_excl = datetime.combine(week_end + timedelta(days=1), dtime.min, tzinfo=timezone.utc)

    all_zones = list(session.exec(select(Zone).where(Zone.active == True).order_by(Zone.domain)).all())  # noqa: E712
    tenants = {t.id: t.name for t in session.exec(select(Tenant)).all()}
    if zone_ids is not None:
        wanted = set(str(z) for z in zone_ids)
        selected = [z for z in all_zones if z.cf_zone_id in wanted]
    else:
        selected = list(all_zones)
    if not selected:
        raise ReportError("No hay dominios visibles en el ámbito para generar el informe.")
    selected.sort(key=lambda z: (z.domain.lower(), z.cf_zone_id))
    zones_param = [z.cf_zone_id for z in selected]

    # 1) Agregados diarios (requests, bloqueos, IPs únicas, eventos firewall) por zona
    day_rows = _query_rows(
        ch,
        DAILY_STATS_SQL,
        {"day_from": week_start, "day_to": week_end, "zones": zones_param},
    )
    stats: dict[str, dict[str, int]] = {}
    for row in day_rows:
        stats[str(row[0])] = {
            "requests": int(row[1] or 0),
            "blocked": int(row[2] or 0),
            "unique_ips": int(row[3] or 0),
            "threats": int(row[4] or 0),
        }

    event_params = {
        "ts_from": ch_param(since),
        "ts_to": ch_param(until_excl),
        "zones": zones_param,
    }
    top_ips: dict[str, list[dict[str, Any]]] = {}
    for row in _query_rows(ch, TOP_IPS_SQL, event_params):
        if row[1]:
            top_ips.setdefault(str(row[0]), []).append({"ip": str(row[1]), "count": int(row[2] or 0)})
    top_asns: dict[str, list[dict[str, Any]]] = {}
    for row in _query_rows(ch, TOP_ASNS_SQL, event_params):
        try:
            asn_num = int(row[1] or 0)
        except (TypeError, ValueError):
            asn_num = 0
        if asn_num > 0:
            top_asns.setdefault(str(row[0]), []).append({
                "asn": f"AS{asn_num}", "name": str(row[2] or ""), "count": int(row[3] or 0),
            })
    top_paths: dict[str, list[dict[str, Any]]] = {}
    for row in _query_rows(ch, TOP_PATHS_SQL, event_params):
        if row[1]:
            top_paths.setdefault(str(row[0]), []).append({"path": str(row[1])[:300], "count": int(row[2] or 0)})

    # 2) Campañas del periodo por zona (total y confirmadas)
    campaigns = list(
        session.exec(
            select(Campaign).where(
                Campaign.zone_id.in_(zones_param),
                Campaign.started_at >= since,
                Campaign.started_at < until_excl,
            ).order_by(Campaign.started_at.desc())
        ).all()
    )
    per_zone_total: dict[str, int] = {}
    per_zone_confirmed: dict[str, int] = {}
    for c in campaigns:
        per_zone_total[c.zone_id] = per_zone_total.get(c.zone_id, 0) + 1
        if c.status == "confirmed":
            per_zone_confirmed[c.zone_id] = per_zone_confirmed.get(c.zone_id, 0) + 1

    domain_by_zone = {z.cf_zone_id: z.domain for z in all_zones}
    zones: list[dict[str, Any]] = []
    totals = {"requests": 0, "blocked": 0, "unique_ips": 0, "threats": 0, "campaigns": 0, "confirmed": 0}
    for z in selected:
        st = stats.get(z.cf_zone_id, {"requests": 0, "blocked": 0, "unique_ips": 0, "threats": 0})
        item = {
            "zone_id": z.cf_zone_id,
            "domain": z.domain,
            "tenant": tenants.get(z.tenant_id, ""),
            "requests": st["requests"],
            "blocked": st["blocked"],
            "unique_ips": st["unique_ips"],
            "threats": st["threats"],
            "campaigns": per_zone_total.get(z.cf_zone_id, 0),
            "confirmed": per_zone_confirmed.get(z.cf_zone_id, 0),
            "top_ips": top_ips.get(z.cf_zone_id, []),
            "top_asns": top_asns.get(z.cf_zone_id, []),
            "top_paths": top_paths.get(z.cf_zone_id, []),
        }
        totals["requests"] += item["requests"]
        totals["blocked"] += item["blocked"]
        totals["unique_ips"] += item["unique_ips"]
        totals["threats"] += item["threats"]
        totals["campaigns"] += item["campaigns"]
        totals["confirmed"] += item["confirmed"]
        zones.append(item)

    # 3) Campañas confirmadas + último análisis IA
    confirmed: list[dict[str, Any]] = []
    for c in campaigns:
        if c.status != "confirmed":
            continue
        analysis = session.exec(
            select(AiAnalysis)
            .where(AiAnalysis.campaign_id == c.id)
            .order_by(AiAnalysis.created_at.desc(), AiAnalysis.id.desc())
        ).first()
        analysis_data: dict[str, Any] | None = None
        if analysis is not None:
            payload: dict[str, Any] = {}
            try:
                parsed = json.loads(analysis.payload)
                if isinstance(parsed, dict):
                    payload = parsed
            except (TypeError, ValueError):
                payload = {}
            fw = payload.get("framework_similarity") if isinstance(payload.get("framework_similarity"), dict) else {}
            matches = fw.get("matches") if isinstance(fw.get("matches"), list) else []
            mitre = payload.get("mitre_attack") if isinstance(payload.get("mitre_attack"), list) else []
            actions = payload.get("recommended_actions") if isinstance(payload.get("recommended_actions"), list) else []
            narrative_md = str(payload.get("narrative") or "")
            narrative_html: Any = ""
            try:
                from markupsafe import Markup

                from app.templating import render_markdown_safe

                narrative_html = Markup(str(render_markdown_safe(narrative_md)))
            except Exception:  # pragma: no cover - sin plantillas disponibles
                narrative_html = ""
            analysis_data = {
                "provider": analysis.provider,
                "model": analysis.model,
                "created_at": analysis.created_at,
                "verdict": payload.get("verdict") or analysis.verdict,
                "confidence": payload.get("confidence", analysis.confidence),
                "campaign_type": str(payload.get("campaign_type") or ""),
                "severity": str(payload.get("severity") or ""),
                "framework_matches": [str(m) for m in matches],
                "framework_evidence": str(fw.get("evidence") or ""),
                "mitre_attack": [str(m) for m in mitre],
                "recommended_actions": [str(a) for a in actions],
                "false_positive_risk": str(payload.get("false_positive_risk") or ""),
                "narrative_md": narrative_md,
                "narrative_html": narrative_html,
            }
        confirmed.append({
            "id": c.id,
            "zone_id": c.zone_id,
            "zone": domain_by_zone.get(c.zone_id, c.zone_id),
            "tenant": tenants.get(next((z.tenant_id for z in selected if z.cf_zone_id == c.zone_id), None), ""),
            "started_at": ensure_utc(c.started_at),
            "ended_at": ensure_utc(c.ended_at) if c.ended_at else None,
            "event_count": int(c.event_count or 0),
            "severity": c.severity or "",
            "rule_name": c.rule_name or c.rule_id or "",
            "analysis": analysis_data,
        })

    return {"zones": zones, "totals": totals, "confirmed_campaigns": confirmed}


# --------------------------------------------------------------------------- render / PDF


def _render_templates(context: dict[str, Any]) -> tuple[str, str]:
    md_env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=False,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    html_env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    md_text = md_env.get_template("weekly.md.j2").render(**context)
    html_text = html_env.get_template("weekly.html.j2").render(**context)
    return md_text, html_text


def render_pdf(html_text: str, pdf_path: Path) -> str | None:
    """Convierte el HTML a PDF con weasyprint. Devuelve None si va bien o el error."""
    try:
        from weasyprint import HTML  # type: ignore[import-not-found]
    except Exception as exc:  # noqa: BLE001 - ImportError o librerías nativas ausentes
        return f"weasyprint no disponible ({type(exc).__name__})"
    try:
        HTML(string=html_text, base_url=str(TEMPLATES_DIR)).write_pdf(str(pdf_path))
        if not pdf_path.is_file() or pdf_path.stat().st_size == 0:
            return "weasyprint no generó el PDF"
        return None
    except Exception as exc:  # noqa: BLE001
        try:
            pdf_path.unlink()
        except OSError:
            pass
        return f"error generando el PDF: {type(exc).__name__}: {exc}"


# --------------------------------------------------------------------------- API principal


def generate_weekly_report(
    week_start: date | None = None,
    week_end: date | None = None,
    *,
    zone_ids: list[str] | None = None,
    scope_key: str = "",
    scope_label: str = "",
    session: Any = None,
    ch: Any = None,
    out_dir: Path | str | None = None,
    now: datetime | None = None,
    ai_summary: bool | None = None,
) -> dict[str, Any]:
    """Genera el informe (MD + HTML + PDF si weasyprint está) y devuelve sus rutas.

    `ai_summary`: True/False fuerza o desactiva el resumen ejecutivo con IA;
    None usa `SIEM_REPORTS_AI` o `reports.ai_summary` de config.yaml (def. True).
    Un fallo de la IA nunca impide generar el informe.
    """
    from app.db import get_sqlite_session

    if week_start is None or week_end is None:
        default_start, default_end = default_week((now or utcnow()).date())
        week_start = week_start or default_start
        week_end = week_end or default_end
    if not isinstance(week_start, date) or not isinstance(week_end, date):
        raise ReportError("Fechas de informe no válidas.")
    _validate_range(week_start, week_end)
    key = _validate_scope_key(scope_key)
    if ch is None:
        raise ReportError("ClickHouse no disponible: no se pueden calcular los agregados del informe.")

    own_session = session is None
    session = session or get_sqlite_session()
    try:
        data = _collect_report_data(week_start, week_end, zone_ids, session, ch)
    except ReportError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise ReportError(f"No se pudieron calcular los datos del informe: {type(exc).__name__}: {exc}") from exc
    finally:
        if own_session:
            session.close()

    moment = ensure_utc(now or utcnow())
    base = report_base(week_start, week_end, key)
    out = Path(out_dir) if out_dir is not None else default_out_dir()
    out.mkdir(parents=True, exist_ok=True)
    zone_count = len({z["zone_id"] for z in data["zones"]})
    if not key:
        label = "todos los dominios" if zone_count else "sin dominios"
    else:
        label = scope_label.strip() or f"ámbito restringido ({zone_count} dominio{'s' if zone_count != 1 else ''})"
    use_ai = _default_ai_summary_enabled() if ai_summary is None else bool(ai_summary)
    ai_result: dict[str, Any] | None = None
    if use_ai:
        ai_result = run_ai_summary(week_start, week_end, data, scope_label=label)

    context = {
        "week_start": week_start.isoformat(),
        "week_end": week_end.isoformat(),
        "generated_at": f"{moment:%Y-%m-%d %H:%M:%S} UTC",
        "scope_label": label,
        "zones": data["zones"],
        "totals": data["totals"],
        "campaigns": data["confirmed_campaigns"],
        "report_base": base,
        "ai_summary": ai_result,
    }
    md_text, html_text = _render_templates(context)

    md_path = out / f"{base}.md"
    html_path = out / f"{base}.html"
    pdf_path = out / f"{base}.pdf"
    md_path.write_text(md_text, encoding="utf-8")
    html_path.write_text(html_text, encoding="utf-8")
    pdf_error = render_pdf(html_text, pdf_path)
    if pdf_error:
        logger.warning("informe %s: PDF no generado: %s", base, pdf_error)
        try:
            pdf_path.unlink()
        except OSError:
            pass
        pdf_path = None  # type: ignore[assignment]

    logger.info("informe semanal %s generado (MD/HTML%s)", base, "/PDF" if pdf_path else "")
    return {
        "base": base,
        "week_start": week_start.isoformat(),
        "week_end": week_end.isoformat(),
        "scope_key": key or None,
        "zones": zone_count,
        "campaigns_confirmed": len(data["confirmed_campaigns"]),
        "generated_at": iso_z(moment),
        "paths": {
            "md": str(md_path),
            "html": str(html_path),
            "pdf": str(pdf_path) if pdf_path is not None else None,
        },
        "pdf_error": pdf_error,
        "ai_summary": (
            {
                "ok": bool(ai_result.get("text")),
                "provider": ai_result.get("provider"),
                "model": ai_result.get("model"),
                "error": ai_result.get("error"),
            }
            if ai_result is not None
            else None
        ),
    }


# --------------------------------------------------------------------------- listado / descarga


def list_reports(out_dir: Path | str | None = None, scope_key: str = "") -> list[dict[str, Any]]:
    """Lista los informes generados del ámbito indicado (más recientes primero)."""
    out = Path(out_dir) if out_dir is not None else default_out_dir()
    key = (scope_key or "").strip()
    if not out.is_dir():
        return []
    groups: dict[str, dict[str, Any]] = {}
    for path in out.iterdir():
        if not path.is_file():
            continue
        match = REPORT_FILE_RE.match(path.name)
        if not match:
            continue
        if (match.group("scope") or "") != key:
            continue
        base = path.name.rsplit(".", 1)[0]
        entry = groups.setdefault(base, {
            "base": base,
            "week_start": match.group("start"),
            "week_end": match.group("end"),
            "scope_key": match.group("scope") or None,
            "files": {},
            "mtime": 0.0,
            "size": 0,
        })
        st = path.stat()
        entry["files"][match.group("ext")] = {"name": path.name, "size": st.st_size}
        entry["mtime"] = max(entry["mtime"], st.st_mtime)
        entry["size"] += st.st_size
    items = list(groups.values())
    for entry in items:
        entry["modified_at"] = datetime.fromtimestamp(entry["mtime"], tz=timezone.utc) if entry["mtime"] else None
    items.sort(key=lambda r: (r["week_end"], r["mtime"]), reverse=True)
    return items


def resolve_report_file(filename: str, out_dir: Path | str | None = None) -> tuple[Path | None, str]:
    """Valida el nombre y devuelve (ruta, scope_key_del_fichero) o (None, '')."""
    name = (filename or "").strip()
    match = REPORT_FILE_RE.match(name)
    if not match or "/" in name or "\\" in name or ".." in name:
        return None, ""
    out = (Path(out_dir) if out_dir is not None else default_out_dir()).resolve()
    path = (out / name).resolve()
    if path.parent != out or not path.is_file():
        return None, ""
    return path, match.group("scope") or ""


def scope_key_for_zones(zone_ids: list[str] | tuple[str, ...]) -> str:
    """Sufijo estable (8 hex) para un conjunto de zonas."""
    import hashlib

    joined = ",".join(sorted(str(z) for z in zone_ids))
    return hashlib.sha1(joined.encode("utf-8")).hexdigest()[:8]


# --------------------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Genera el informe semanal SIEM-LXC (Markdown/HTML/PDF)")
    parser.add_argument("--start", default=None, help="Fecha inicio AAAA-MM-DD (UTC)")
    parser.add_argument("--end", default=None, help="Fecha fin AAAA-MM-DD (UTC), inclusive")
    parser.add_argument("--no-ai", action="store_true", help="No incluir el resumen ejecutivo con IA")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    from config_loader import load_env

    load_env()
    try:
        ws = date.fromisoformat(args.start) if args.start else None
        we = date.fromisoformat(args.end) if args.end else None
    except ValueError:
        logger.error("Fechas no válidas (usa AAAA-MM-DD)")
        return 2
    if (ws is None) != (we is None):
        logger.error("Indica --start y --end juntos, o ninguno (por defecto la última semana completa)")
        return 2

    from app.db import get_clickhouse_client, get_sqlite_session
    from app.migrations import ensure_schema

    ensure_schema()
    try:
        ch = get_clickhouse_client()
    except Exception as exc:  # noqa: BLE001
        logger.error("ClickHouse no disponible: %s", exc)
        return 1
    try:
        with get_sqlite_session() as session:
            result = generate_weekly_report(ws, we, session=session, ch=ch, ai_summary=False if args.no_ai else None)
    except ReportError as exc:
        logger.error("Informe fallido: %s", exc)
        return 1
    finally:
        close = getattr(ch, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass
    print(json.dumps(result, ensure_ascii=False))
    if result.get("pdf_error"):
        logger.warning("El PDF no se ha generado: %s", result["pdf_error"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
