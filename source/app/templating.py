"""Plantillas Jinja2, renderizado y filtros/etiquetas comunes de la consola."""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Request
from fastapi.templating import Jinja2Templates
from markupsafe import Markup

from app.scope import ROLE_LABELS
from app.version import current_version

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
STATIC_DIR = Path(__file__).resolve().parent / "static"

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

STATUS_LABELS = {
    "new": "nueva",
    "analyzed": "analizada",
    "confirmed": "confirmada",
    "false_positive": "falso positivo",
}
STATUS_CSS = {
    "new": "status-new",
    "analyzed": "status-analyzed",
    "confirmed": "status-confirmed",
    "false_positive": "status-fp",
}
SEVERITY_LABELS = {
    "baja": "baja",
    "media": "media",
    "alta": "alta",
    "critica": "crítica",
    "critical": "crítica",
}
SEVERITY_CSS = {
    "baja": "sev-baja",
    "media": "sev-media",
    "alta": "sev-alta",
    "critica": "sev-critica",
    "critical": "sev-critica",
}
IOC_TYPES = ["ip", "domain", "user_agent", "path_pattern", "asn"]
IOC_SOURCES = ["manual", "tweetfeed", "openphish", "artex", "ai"]
UPDATE_STATE_LABELS = {
    "idle": "Sin actividad",
    "running": "En curso",
    "success": "Completada",
    "failed": "Fallida",
    "rolled_back": "Revertida",
}
UPDATE_STATE_CSS = {
    "idle": "u-idle",
    "running": "u-running",
    "success": "u-success",
    "failed": "u-failed",
    "rolled_back": "u-rolled",
}
UPDATE_PHASE_LABELS = {
    "downloading": "Descargando release",
    "backing_up": "Creando copia de seguridad",
    "installing_deps": "Revisando dependencias",
    "validating": "Validando el código nuevo",
    "swapping": "Instalando el código nuevo",
    "migrating": "Aplicando migraciones",
    "restarting": "Reiniciando el servicio",
    "rolling_back": "Revirtiendo al backup",
    "done": "Terminado",
}


def fmt_dt(value: Any) -> str:
    """Datetime -> 'YYYY-MM-DD HH:MM:SS UTC' (o '—' si es None)."""
    if value is None or value == "":
        return "—"
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return str(value)


def fmt_dt_short(value: Any) -> str:
    """Datetime -> 'YYYY-MM-DD HH:MM'."""
    if value is None or value == "":
        return "—"
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M")
    return str(value)


_MESES_CORTOS = ("ene", "feb", "mar", "abr", "may", "jun",
                 "jul", "ago", "sep", "oct", "nov", "dic")
_ISO_STRING_RE = re.compile(
    r"^(\d{4})-(\d{1,2})-(\d{1,2})(?:[T ](\d{1,2}):(\d{2})(?::(\d{2}))?)?"
)


def fmt_dt_iso(value: Any, with_seconds: bool = False) -> str:
    """ISO-8601 ('2026-12-26T22:04:37Z') -> '26 dic 2026, 22:04' (o con segundos).

    Para las fechas crudas que llegan de la evidencia de campaña (strings ISO de
    ClickHouse) y deben leerse claro en pantalla. Si no parsea, se devuelve tal
    cual (no se pierde información).
    """
    if value is None or value == "":
        return "—"
    m = _ISO_STRING_RE.match(str(value).strip().replace("Z", ""))
    if not m:
        return str(value)
    year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
    hh = int(m.group(4) or 0)
    mm = int(m.group(5) or 0)
    ss = int(m.group(6) or 0)
    if not (1 <= month <= 12 and 1 <= day <= 31):
        return str(value)
    out = f"{day:02d} {_MESES_CORTOS[month - 1]} {year}, {hh:02d}:{mm:02d}"
    if with_seconds:
        out += f":{ss:02d}"
    return out


def fmt_int(value: Any) -> str:
    try:
        return f"{int(value):,}".replace(",", ".")
    except (TypeError, ValueError):
        return "—"


_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
_BOLD_RE = re.compile(r"\*\*([^*\n]+)\*\*")
_HEADING_RE = re.compile(r"^(#{1,4})\s+(.*)$")
_BULLET_RE = re.compile(r"^\s*[-*]\s+(.*)$")
_NUMBERED_RE = re.compile(r"^\s*\d+[.)]\s+(.*)$")


def _md_inline(text: str) -> str:
    """Markdown inline mínimo sobre texto YA escapado (bold y `code`)."""
    out = _INLINE_CODE_RE.sub(r"<code>\1</code>", text)
    out = _BOLD_RE.sub(r"<strong>\1</strong>", out)
    return out


def render_markdown_safe(text: Any) -> Markup:
    """Renderiza Markdown básico a HTML seguro (sin HTML crudo ni enlaces).

    Se escapa TODO el texto primero y solo se generan las etiquetas que
    produce este renderizador: encabezados, listas, párrafos, <strong> y <code>.
    Pensado para narrativas de IA (contenido no confiable).
    """
    if text is None:
        return Markup("")
    raw = str(text).replace("\r\n", "\n").replace("\r", "\n").strip()
    if not raw:
        return Markup("")

    lines = raw.split("\n")
    parts: list[str] = []
    paragraph: list[str] = []
    list_kind: str | None = None  # "ul" | "ol"
    list_items: list[str] = []

    def flush_paragraph() -> None:
        if paragraph:
            parts.append("<p>" + "<br>".join(_md_inline(html.escape(line)) for line in paragraph) + "</p>")
            paragraph.clear()

    def flush_list() -> None:
        nonlocal list_kind
        if list_kind and list_items:
            items = "".join(f"<li>{_md_inline(html.escape(item))}</li>" for item in list_items)
            parts.append(f"<{list_kind}>{items}</{list_kind}>")
        list_kind = None
        list_items.clear()

    for line in lines:
        stripped = line.strip()
        if not stripped:
            flush_paragraph()
            flush_list()
            continue
        heading = _HEADING_RE.match(stripped)
        if heading:
            flush_paragraph()
            flush_list()
            level = min(6, len(heading.group(1)) + 2)  # # -> h3 ... #### -> h6
            parts.append(f"<h{level}>{_md_inline(html.escape(heading.group(2).strip()))}</h{level}>")
            continue
        bullet = _BULLET_RE.match(line)
        if bullet:
            flush_paragraph()
            if list_kind != "ul":
                flush_list()
                list_kind = "ul"
            list_items.append(bullet.group(1).strip())
            continue
        numbered = _NUMBERED_RE.match(line)
        if numbered:
            flush_paragraph()
            if list_kind != "ol":
                flush_list()
                list_kind = "ol"
            list_items.append(numbered.group(1).strip())
            continue
        flush_list()
        paragraph.append(stripped)

    flush_paragraph()
    flush_list()
    return Markup("".join(parts))


def render(
    request: Request,
    template_name: str,
    context: dict[str, Any] | None = None,
    status_code: int = 200,
):
    """TemplateResponse con `request` ya incluido en el contexto."""
    ctx: dict[str, Any] = {"request": request}
    if context:
        ctx.update(context)
    return templates.TemplateResponse(request, template_name, ctx, status_code=status_code)


templates.env.filters["dt"] = fmt_dt
templates.env.filters["dt_short"] = fmt_dt_short
templates.env.filters["dtiso"] = fmt_dt_iso
templates.env.filters["num"] = fmt_int
templates.env.filters["md"] = render_markdown_safe
templates.env.globals["ROLE_LABELS"] = ROLE_LABELS
templates.env.globals["STATUS_LABELS"] = STATUS_LABELS
templates.env.globals["STATUS_CSS"] = STATUS_CSS
templates.env.globals["SEVERITY_LABELS"] = SEVERITY_LABELS
templates.env.globals["SEVERITY_CSS"] = SEVERITY_CSS
templates.env.globals["IOC_TYPES"] = IOC_TYPES
templates.env.globals["IOC_SOURCES"] = IOC_SOURCES
templates.env.globals["APP_VERSION"] = current_version()
templates.env.globals["UPDATE_STATE_LABELS"] = UPDATE_STATE_LABELS
templates.env.globals["UPDATE_STATE_CSS"] = UPDATE_STATE_CSS
templates.env.globals["UPDATE_PHASE_LABELS"] = UPDATE_PHASE_LABELS
