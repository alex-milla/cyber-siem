"""Exportación determinista de datos de una campaña: CSV, JSON y Markdown (v0.0.0.20).

Cada dataset define los formatos admitidos y qué necesita (evidencia de
ClickHouse, artefacto del extractor, análisis IA o hilo de chat). Las funciones
son puras (dicts/lists -> texto) para poder testearlas sin red; la ruta de
views.py se encarga del ámbito, los permisos y las cabeceras de descarga.
"""
from __future__ import annotations

import csv
import html as _html
import io
import json
from datetime import datetime, timezone
from typing import Any

# BOM UTF-8 para que Excel abra bien los CSV con acentos/ño.
CSV_BOM = "﻿"

MEDIA_TYPES = {
    "csv": "text/csv; charset=utf-8",
    "json": "application/json; charset=utf-8",
    "md": "text/markdown; charset=utf-8",
}

# dataset -> {formats, requires, label} ; `requires`:
#   evidencia -> datos de ClickHouse (build_campaign_evidence)
#   extractor -> artefacto del agente extractor_indicadores
#   analisis  -> AiAnalysis (payload) de la campaña
#   chat      -> mensajes del hilo de la campaña
DATASETS: dict[str, dict[str, Any]] = {
    "evidencia": {"formats": ("json",), "requires": "evidencia",
                  "label": "Evidencia completa (JSON)"},
    "ips": {"formats": ("csv", "json"), "requires": "evidencia",
             "label": "Top atacantes / IPs"},
    "paths": {"formats": ("csv", "json"), "requires": "evidencia",
              "label": "Paths con conteos"},
    "user_agents": {"formats": ("csv", "json"), "requires": "evidencia",
                    "label": "User-Agents con conteos"},
    "timeline": {"formats": ("csv", "json"), "requires": "evidencia",
                 "label": "Timeline de la campaña"},
    "eventos": {"formats": ("csv", "json"), "requires": "evidencia",
                "label": "Muestra de eventos crudos"},
    "historial": {"formats": ("csv", "json"), "requires": "evidencia",
                  "label": "Historial 90 días (otras zonas del tenant)"},
    "indicadores": {"formats": ("csv", "json"), "requires": "extractor",
                    "label": "Indicadores extraídos"},
    "informe": {"formats": ("md", "json", "html", "pdf"), "requires": "analisis",
                "label": "Informe IA"},
    "informe_medida": {"formats": ("md", "json"), "requires": "informe_medida",
                      "label": "Informe IA a medida"},
    "chat": {"formats": ("md",), "requires": "chat",
             "label": "Transcripción del chat"},
}


def csv_text(headers: list[str], rows: list[list[Any]]) -> str:
    """CSV con cabecera, escapado estándar (comillas/comas/saltos) y BOM."""
    buf = io.StringIO()
    writer = csv.writer(buf, quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")
    writer.writerow(headers)
    for row in rows:
        writer.writerow(["" if v is None else v for v in row])
    return CSV_BOM + buf.getvalue()


def _s(value: Any) -> str:
    return "" if value is None else str(value)


# --------------------------------------------------------------------------- datasets de evidencia


def _ips_rows(evidence: dict[str, Any]) -> tuple[list[str], list[list[Any]]]:
    return (
        ["ip", "asn", "asn_name", "country", "count", "first_seen", "last_seen"],
        [[_s(r.get("ip")), _s(r.get("asn")), _s(r.get("asn_name")), _s(r.get("country")),
          r.get("count", 0), _s(r.get("first_seen")), _s(r.get("last_seen"))]
         for r in (evidence.get("ips") or [])],
    )


def _paths_rows(evidence: dict[str, Any]) -> tuple[list[str], list[list[Any]]]:
    return (
        ["path", "count"],
        [[_s(r.get("path")), r.get("count", 0)] for r in (evidence.get("paths_detail") or [])],
    )


def _uas_rows(evidence: dict[str, Any]) -> tuple[list[str], list[list[Any]]]:
    return (
        ["user_agent", "count"],
        [[_s(r.get("user_agent")), r.get("count", 0)] for r in (evidence.get("user_agents_detail") or [])],
    )


def _timeline_rows(evidence: dict[str, Any]) -> tuple[list[str], list[list[Any]]]:
    return (
        ["bucket", "count"],
        [[_s(r.get("minute")), r.get("count", 0)] for r in (evidence.get("timeline") or [])],
    )


def _events_rows(evidence: dict[str, Any]) -> tuple[list[str], list[list[Any]]]:
    headers = ["datetime", "ip", "asn", "asn_name", "country", "method", "path",
               "user_agent", "status", "action", "rule_id"]
    rows = [[_s(e.get(k)) for k in headers] for e in (evidence.get("raw_events") or [])]
    return headers, rows


def _history_rows(evidence: dict[str, Any]) -> tuple[list[str], list[list[Any]]]:
    return (
        ["domain", "zone_id", "ip", "count", "first_seen", "last_seen"],
        [[_s(r.get("domain")), _s(r.get("zone_id")), _s(r.get("ip")), r.get("count", 0),
          _s(r.get("first_seen")), _s(r.get("last_seen"))]
         for r in (evidence.get("campaign_history") or [])],
    )


def evidence_csv(dataset: str, evidence: dict[str, Any]) -> str:
    builders = {
        "ips": _ips_rows,
        "paths": _paths_rows,
        "user_agents": _uas_rows,
        "timeline": _timeline_rows,
        "eventos": _events_rows,
        "historial": _history_rows,
    }
    headers, rows = builders[dataset](evidence)
    return csv_text(headers, rows)


def evidence_json(evidence: dict[str, Any]) -> str:
    return json.dumps(evidence, ensure_ascii=False, indent=2, default=str)


def evidence_dataset_json(dataset: str, evidence: dict[str, Any]) -> str:
    keys = {
        "ips": "ips", "paths": "paths_detail", "user_agents": "user_agents_detail",
        "timeline": "timeline", "eventos": "raw_events", "historial": "campaign_history",
    }
    data = {
        "campaign_id": evidence.get("campaign_id"),
        "zone": evidence.get("zone"),
        "window": evidence.get("window"),
        "coverage": evidence.get("coverage") or {},
        keys[dataset]: evidence.get(keys[dataset]) or [],
    }
    return json.dumps(data, ensure_ascii=False, indent=2, default=str)


# --------------------------------------------------------------------------- indicadores (extractor)


def _indicator_rows(indicators: list[dict[str, Any]]) -> tuple[list[str], list[list[Any]]]:
    headers = ["type", "value", "role", "count", "first_seen", "last_seen",
               "confidence", "source", "tags", "suggested_ioc", "notes"]
    rows = []
    for ind in indicators:
        if not isinstance(ind, dict):
            continue
        tags = ind.get("tags") or []
        if isinstance(tags, (list, tuple)):
            tags = ";".join(str(t) for t in tags)
        rows.append([
            _s(ind.get("type")), _s(ind.get("value")), _s(ind.get("role")),
            ind.get("count", 0), _s(ind.get("first_seen")), _s(ind.get("last_seen")),
            ind.get("confidence", 0), _s(ind.get("source")), _s(tags),
            "1" if ind.get("suggested_ioc") else "0", _s(ind.get("notes")),
        ])
    return headers, rows


def indicators_csv(payload: dict[str, Any]) -> str:
    headers, rows = _indicator_rows(list(payload.get("indicators") or []))
    return csv_text(headers, rows)


def indicators_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str)


# --------------------------------------------------------------------------- informe IA (Markdown)


def _md_escape_cell(text: Any) -> str:
    return _s(text).replace("|", "\\|").replace("\n", " ")


def _md_table(headers: list[str], rows: list[list[Any]]) -> str:
    if not rows:
        return "_(sin datos)_"
    out = ["| " + " | ".join(headers) + " |",
           "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        out.append("| " + " | ".join(_md_escape_cell(v) for v in row) + " |")
    return "\n".join(out)


def analysis_markdown(
    *,
    campaign: Any,
    domain: str,
    tenant_name: str,
    payload: dict[str, Any],
    provider: str,
    model: str,
    created_at: Any,
) -> str:
    """Informe Markdown determinista a partir del payload de AiAnalysis."""
    def _dt(value: Any) -> str:
        if isinstance(value, datetime):
            if value.tzinfo is None:
                value = value.replace(tzinfo=timezone.utc)
            return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        return _s(value) or "—"

    lines: list[str] = [
        f"# Informe de campaña {campaign.id}",
        "",
        f"- **Dominio:** {domain}" + (f" · **tenant:** {tenant_name}" if tenant_name else ""),
        f"- **Ventana (UTC):** {_dt(campaign.started_at)} → {_dt(campaign.ended_at or campaign.started_at)}",
        f"- **Eventos:** {campaign.event_count}",
        f"- **Estado:** {campaign.status} · **Severidad:** {campaign.severity or '—'}",
        f"- **Análisis IA:** {provider}/{model} · {_dt(created_at)}",
        "",
    ]
    if payload.get("analysis_fallback"):
        lines += ["> **Informe de respaldo automático.** Motivo: "
                  f"`{_s(payload.get('fallback_reason'))}`", ""]
    lines += [
        "## Resumen",
        "",
        _s(payload.get("summary") or "_(sin resumen)_"),
        "",
        "## Veredicto",
        "",
        f"- **Veredicto:** {_s(payload.get('verdict'))} (confianza "
        f"{int(round(float(payload.get('confidence') or 0) * 100))}%)",
        f"- **Tipo:** {_s(payload.get('campaign_type'))} · **Severidad:** {_s(payload.get('severity'))} "
        f"· **Riesgo de FP:** {_s(payload.get('false_positive_risk'))}",
        f"- **MITRE ATT&CK:** {', '.join(payload.get('mitre_attack') or []) or '—'}",
    ]
    fw = payload.get("framework_similarity") or {}
    if isinstance(fw, dict) and (fw.get("matches") or fw.get("evidence")):
        lines.append(f"- **Frameworks similares:** {', '.join(fw.get('matches') or []) or '—'}"
                     + (f" — {fw.get('evidence')}" if fw.get("evidence") else ""))
    if payload.get("osint_status"):
        lines.append(f"- **OSINT:** {_s(payload.get('osint_status'))}")
    cov = payload.get("coverage") or {}
    if cov.get("events_total"):
        lines.append(f"- **Cobertura:** {cov.get('events_sampled', 0)} de {cov.get('events_total', 0)} "
                     f"eventos ({_s(cov.get('sample_strategy'))})")
    lines += ["", "## Narrativa", "", _s(payload.get("narrative") or "_(sin narrativa)_"), ""]

    actions = payload.get("recommended_actions") or []
    if actions:
        lines += ["## Acciones recomendadas", ""] + [f"- {a}" for a in actions] + [""]

    indicators = [i for i in (payload.get("indicators") or []) if isinstance(i, dict)]
    if indicators:
        headers, rows = _indicator_rows(indicators)
        lines += ["## Indicadores", "", _md_table(headers, rows), ""]

    observed = [e for e in (payload.get("observed_evidence") or []) if isinstance(e, dict)]
    if observed:
        lines += ["## Evidencia observada", "",
                   _md_table(["Afirmación", "Evidencia", "Conf.", "Fuente"],
                             [[e.get("claim"), e.get("evidence"),
                               f"{int(round(float(e.get('confidence') or 0) * 100))}%",
                               e.get("source", "logs")] for e in observed]), ""]

    findings = [f for f in (payload.get("osint_findings") or []) if isinstance(f, dict)]
    known = [k for k in (payload.get("known_campaigns") or []) if isinstance(k, dict)]
    if known or findings:
        lines += ["## OSINT y campañas conocidas", ""]
        for kc in known:
            lines.append(f"- **{_s(kc.get('name'))}** (conf. "
                         f"{int(round(float(kc.get('confidence') or 0) * 100))}%) — {_s(kc.get('evidence'))}"
                         + (f" ([fuente]({_s(kc.get('source_url'))}))" if kc.get("source_url") else ""))
        if findings:
            lines += ["", _md_table(
                ["Indicador", "Hallazgo", "Campaña", "Verificado", "Fuente"],
                [[f.get("indicator"), f.get("summary"), f.get("known_campaign"),
                  "sí" if f.get("verified") else "no", _s(f.get("source_url")) or "sin URL"]
                 for f in findings]), ""]
    limitations = payload.get("limitations") or []
    if limitations:
        lines += ["## Limitaciones", ""] + [f"- {l}" for l in limitations] + [""]
    lines += ["---", "", f"Informe generado por SIEM-LXC el {_dt(created_at)}.",
              f"Campaña: `{campaign.id}` · dominio: `{domain}`."]
    return "\n".join(lines)


def analysis_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str)


# --------------------------------------------------------------------------- informe IA (HTML)


_REPORT_CSS = """
body{font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;margin:0;background:#f4f6f9;
color:#1c2733;line-height:1.55;padding:2rem}
main{max-width:900px;margin:0 auto;background:#fff;border:1px solid #dbe3ec;border-radius:8px;padding:2rem}
h1{font-size:1.45rem;margin:.2rem 0 .6rem}h2{font-size:1.15rem;margin:1.4rem 0 .4rem;border-bottom:1px solid #e3e9f0;padding-bottom:.2rem}
h3{font-size:1rem;margin:1rem 0 .3rem}code{background:#eef2f7;border-radius:3px;padding:.05rem .3rem;font-size:.9em}
ul{padding-left:1.2rem}li{margin:.15rem 0}
table{border-collapse:collapse;width:100%;font-size:.85rem;margin:.5rem 0}
th,td{border:1px solid #dbe3ec;padding:.3rem .45rem;text-align:left;vertical-align:top}
th{background:#eef2f7}tr:nth-child(even) td{background:#f8fafc}
.meta{color:#51606f;font-size:.86rem}blockquote{border-left:3px solid #f58220;margin:.6rem 0;padding:.2rem .8rem;background:#fff7ef}
footer{margin-top:2rem;color:#6b7885;font-size:.78rem;border-top:1px solid #e3e9f0;padding-top:.6rem}
"""


def _esc(value: Any) -> str:
    return _html.escape(_s(value))


def _html_table(headers: list[str], rows: list[list[Any]]) -> str:
    if not rows:
        return "<p class='meta'>_(sin datos)_</p>"
    out = ["<table><thead><tr>" + "".join(f"<th>{_esc(h)}</th>" for h in headers) + "</tr></thead><tbody>"]
    for row in rows:
        out.append("<tr>" + "".join(f"<td>{_esc(v)}</td>" for v in row) + "</tr>")
    out.append("</tbody></table>")
    return "".join(out)


def analysis_html(
    *,
    campaign: Any,
    domain: str,
    tenant_name: str,
    payload: dict[str, Any],
    provider: str,
    model: str,
    created_at: Any,
) -> str:
    """Informe HTML autónomo (CSS inline, sin recursos externos) del payload de AiAnalysis."""
    def dt(value: Any) -> str:
        return _md_dt(value)

    parts: list[str] = [
        "<!doctype html><html lang='es'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        f"<title>Informe de campaña {_esc(campaign.id)}</title>",
        f"<style>{_REPORT_CSS}</style></head><body><main>",
        f"<h1>Informe de campaña {_esc(campaign.id)}</h1>",
        "<p class='meta'>",
        f"Dominio <strong>{_esc(domain)}</strong>",
        (f" · tenant <strong>{_esc(tenant_name)}</strong>" if tenant_name else ""),
        f" · ventana {dt(campaign.started_at)} → {dt(campaign.ended_at or campaign.started_at)} (UTC)",
        f" · {campaign.event_count} eventos · estado {campaign.status} · severidad {campaign.severity or '—'}",
        f"<br>Análisis IA: {_esc(provider)}/{_esc(model)} · {dt(created_at)}",
        "</p>",
    ]
    if payload.get("analysis_fallback"):
        parts.append(f"<blockquote><strong>Informe de respaldo automático.</strong> Motivo: "
                     f"<code>{_esc(payload.get('fallback_reason'))}</code></blockquote>")
    parts += [
        "<h2>Resumen</h2>", f"<p><strong>{_esc(payload.get('summary') or 'sin resumen')}</strong></p>",
        "<h2>Veredicto</h2><ul>",
        f"<li><strong>Veredicto:</strong> {_esc(payload.get('verdict'))} "
        f"(confianza {int(round(float(payload.get('confidence') or 0) * 100))}%)</li>",
        f"<li><strong>Tipo:</strong> {_esc(payload.get('campaign_type'))} · "
        f"<strong>Severidad:</strong> {_esc(payload.get('severity'))} · "
        f"<strong>Riesgo de FP:</strong> {_esc(payload.get('false_positive_risk'))}</li>",
        f"<li><strong>MITRE ATT&amp;CK:</strong> {_esc(', '.join(payload.get('mitre_attack') or []) or '—')}</li>",
    ]
    fw = payload.get("framework_similarity") or {}
    if isinstance(fw, dict) and (fw.get("matches") or fw.get("evidence")):
        parts.append(f"<li><strong>Frameworks similares:</strong> "
                     f"{_esc(', '.join(fw.get('matches') or []) or '—')}"
                     + (f" — {_esc(fw.get('evidence'))}" if fw.get("evidence") else "") + "</li>")
    if payload.get("osint_status"):
        parts.append(f"<li><strong>OSINT:</strong> {_esc(payload.get('osint_status'))}</li>")
    cov = payload.get("coverage") or {}
    if cov.get("events_total"):
        parts.append(f"<li><strong>Cobertura:</strong> {cov.get('events_sampled', 0)} de "
                     f"{cov.get('events_total', 0)} eventos ({_esc(cov.get('sample_strategy'))})</li>")
    parts.append("</ul>")
    # Narrativa en Markdown básico: reutiliza el renderizador seguro de la consola
    from app.templating import render_markdown_safe

    parts.append("<h2>Narrativa</h2>")
    parts.append(str(render_markdown_safe(payload.get("narrative") or "")) or "<p class='meta'>sin narrativa</p>")
    actions = payload.get("recommended_actions") or []
    if actions:
        parts.append("<h2>Acciones recomendadas</h2><ul>" + "".join(f"<li>{_esc(a)}</li>" for a in actions) + "</ul>")
    indicators = [i for i in (payload.get("indicators") or []) if isinstance(i, dict)]
    if indicators:
        headers, rows = _indicator_rows(indicators)
        parts.append("<h2>Indicadores</h2>")
        parts.append(_html_table(headers, rows))
    observed = [e for e in (payload.get("observed_evidence") or []) if isinstance(e, dict)]
    if observed:
        parts.append("<h2>Evidencia observada</h2>")
        parts.append(_html_table(["Afirmación", "Evidencia", "Conf.", "Fuente"],
                                 [[e.get("claim"), e.get("evidence"),
                                   f"{int(round(float(e.get('confidence') or 0) * 100))}%",
                                   e.get("source", "logs")] for e in observed]))
    findings = [f for f in (payload.get("osint_findings") or []) if isinstance(f, dict)]
    known = [k for k in (payload.get("known_campaigns") or []) if isinstance(k, dict)]
    if known or findings:
        parts.append("<h2>OSINT y campañas conocidas</h2><ul>")
        for kc in known:
            parts.append(f"<li><strong>{_esc(kc.get('name'))}</strong> (conf. "
                         f"{int(round(float(kc.get('confidence') or 0) * 100))}%) — {_esc(kc.get('evidence'))}"
                         + (f" · <a href='{_esc(kc.get('source_url'))}'>fuente</a>" if kc.get("source_url") else "")
                         + "</li>")
        parts.append("</ul>")
        if findings:
            parts.append(_html_table(["Indicador", "Hallazgo", "Campaña", "Verificado", "Fuente"],
                                     [[f.get("indicator"), f.get("summary"), f.get("known_campaign"),
                                       "sí" if f.get("verified") else "no", _s(f.get("source_url")) or "sin URL"]
                                      for f in findings]))
    limitations = payload.get("limitations") or []
    if limitations:
        parts.append("<h2>Limitaciones</h2><ul>" + "".join(f"<li>{_esc(l)}</li>" for l in limitations) + "</ul>")
    parts += [
        f"<footer>Informe generado por SIEM-LXC el {dt(created_at)}. "
        f"Campaña <code>{_esc(campaign.id)}</code> · dominio <code>{_esc(domain)}</code>.</footer>",
        "</main></body></html>",
    ]
    return "".join(parts)


# --------------------------------------------------------------------------- chat (Markdown)


def _md_dt(value: Any) -> str:
    """Datetime/ISO -> 'YYYY-MM-DD HH:MM:SS UTC' legible para Markdown."""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    text = _s(value)
    if not text or text == "None":
        return "—"
    return text


def chat_markdown(*, campaign: Any, domain: str, messages: list[dict[str, Any]]) -> str:
    """Transcripción Markdown del hilo append-only de la campaña."""
    lines = [f"# Chat de la campaña {campaign.id}", "",
             f"Dominio: {domain} · Ventana (UTC): "
             f"{_md_dt(campaign.started_at)} → {_md_dt(campaign.ended_at or campaign.started_at)}", ""]
    if not messages:
        lines += ["_(todavía no hay preguntas sobre esta campaña)_"]
    for m in messages:
        who = (m.get("author") or "Analista") if m.get("role") == "user" else "Agente IA"
        meta = [f"### #{m.get('id')} — {who} · {_md_dt(m.get('created_at'))}"]
        if m.get("role") == "assistant" and m.get("provider"):
            meta.append(f"_{_s(m.get('provider'))}/{_s(m.get('model'))}_")
        if m.get("correction_of"):
            meta.append(f"_Corrección/matiz respecto al mensaje #{m.get('correction_of')}_")
        lines += [" ".join(meta), "", _s(m.get("content") or "").strip(), ""]
    return "\n".join(lines)
