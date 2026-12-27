"""Tareas IA: cadenas de proveedores con fallback, validación Pydantic y análisis de campañas.

Flujo de análisis de una campaña (spec §10):
    build_campaign_context(campaign_id)
      -> run_task("analisis_profundo", SYSTEM_PROMPT, json.dumps(contexto), validators)
      -> guardar AiAnalysis en SQLite (status de la campaña: new -> analyzed)
      -> visible en la consola.

Incluye también la consulta ad-hoc en lenguaje natural (`consulta_adhoc`):
build_scope_snapshot() (resumen acotado al ámbito del usuario) -> run_text_task()
-> AiQuery guardada como historial del usuario.

Uso manual:
    python -m ai.router --analyze CMP_ID
    python -m ai.router --triage [--save]
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from datetime import datetime, time as dtime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml

from ai.client import AiProvider
from ai.sanitizer import sanitize
from ai.schemas import CampaignAnalysis, TriageSummary
from app.timeutils import ch_param, ensure_utc, iso_z, utcnow
from config_loader import BASE_DIR, load_env

logger = logging.getLogger("siem.ai")

ANALYSIS_TASK = "analisis_profundo"
TRIAGE_TASK = "triage_diario"
ASK_TASK = "consulta_adhoc"
MAX_QUESTION_LENGTH = 1000
SNAPSHOT_DAYS = 7
MAX_SNAPSHOT_ZONES = 50
TASK_SCHEMAS: dict[str, type] = {
    ANALYSIS_TASK: CampaignAnalysis,
    TRIAGE_TASK: TriageSummary,
}

SYSTEM_PROMPT = """Eres un analista de ciberseguridad blue team senior. Recibirás el contexto
agregado de una campaña de eventos de seguridad de un SIEM (JSON). Tu tarea:

1. Clasifica el veredicto, tipo de campaña y severidad.
2. Compara con TTPs conocidos de frameworks ofensivos agénticos (ARTEX, Cairn,
   HexStrike, PentAGI, Agent Zero) y de escáneres clásicos. Señala similitudes
   SOLO si hay evidencia en los datos (UA explícito, paths en fases, pools
   residenciales rotando ASN, cadencia de requests).
3. Mapea a tácticas/técnicas de MITRE ATT&CK (IDs concretos).
4. NO afirmes nada que no esté soportado por los datos. Usa confidence honesto.
5. Si el contexto es insuficiente, verdict = "unknown" y confidence bajo.

Responde EXCLUSIVAMENTE con JSON válido con este esquema:
{verdict, confidence, campaign_type, framework_similarity: {matches, evidence},
 mitre_attack, severity, narrative, recommended_actions, false_positive_risk}

Valores permitidos:
- verdict: malicious_scan | brute_force | credential_stuffing | recon | benign | unknown
- confidence: número entre 0 y 1
- severity: baja | media | alta | critica
- false_positive_risk: bajo | medio | alto
- campaign_type: texto corto en snake_case
- narrative: explicación en español (Markdown básico: párrafos, listas, **negrita**, `código`)
- framework_similarity.matches: lista de frameworks/escáneres con similitud demostrada
- mitre_attack: lista de IDs de técnica (p. ej. T1110, T1595.002)
- recommended_actions: lista de acciones concretas recomendadas"""

TRIAGE_SYSTEM_PROMPT = """Eres un analista de ciberseguridad blue team senior. Recibirás el contexto
agregado de una campaña detectada por un SIEM (JSON). Priorízala para triaje:

Responde EXCLUSIVAMENTE con JSON válido con este esquema:
{campaign_id, priority, one_liner}

- campaign_id: el mismo del contexto
- priority: entero de 1 (máxima urgencia) a 5 (ruido probable)
- one_liner: resumen en una frase en español
Basa la prioridad solo en la evidencia del contexto; si es insuficiente, sé
conservador (prioridad 4-5)."""


ASK_SYSTEM_PROMPT = """Eres un analista de ciberseguridad blue team senior. Respondes preguntas del
operador sobre su SIEM usando ÚNICAMENTE el resumen JSON que se te entrega
(agregados de los últimos días, campañas recientes e IoCs de su ámbito).

Reglas:
- Responde en español, claro y conciso (máximo ~250 palabras u 8 viñetas).
- Usa solo los datos del JSON; no inventes ni supongas cifras. Si el JSON no
  tiene información suficiente para responder, dilo explícitamente.
- Cita las cifras relevantes (peticiones, bloqueos, IPs, ASN, paths, campañas)
  y aclara el periodo al que se refieren.
- Formato Markdown básico: párrafos cortos, listas, **negrita** y `código` para
  IPs, paths o IDs. Sin tablas.
- No pidas ni muestres datos fuera de ese JSON.

Esquema del resumen JSON: {periodo, ambito, totales_periodo, por_dominio,
top_ips, top_asn, top_paths, top_user_agents, acciones_waf, paises,
campanas_recientes, iocs}."""


class AiError(RuntimeError):
    """No se pudo obtener una salida IA válida (cadena agotada, contexto, etc.)."""


class QuestionError(ValueError):
    """Pregunta ad-hoc vacía o demasiado larga (error del usuario, HTTP 400)."""


# --------------------------------------------------------------------------- configuración


def load_ai_config(path: str | Path | None = None) -> dict[str, Any]:
    """Carga config/ai.yaml (o SIEM_AI_CONFIG / ruta indicada)."""
    import os

    if path is not None:
        cfg_path = Path(path)
    else:
        override = (os.environ.get("SIEM_AI_CONFIG") or "").strip()
        cfg_path = Path(override) if override else BASE_DIR / "config" / "ai.yaml"
    try:
        cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
    except FileNotFoundError as exc:
        raise AiError(f"No se encuentra la configuración IA: {cfg_path}") from exc
    except (OSError, yaml.YAMLError) as exc:
        raise AiError(f"Configuración IA inválida ({cfg_path}): {exc}") from exc
    if not isinstance(cfg, dict):
        raise AiError(f"Configuración IA inválida ({cfg_path}): se esperaba un mapeo YAML")
    return cfg


# --------------------------------------------------------------------------- parseo y cadena


def _extract_json(raw: str) -> dict[str, Any]:
    """Extrae el objeto JSON de la respuesta del modelo (tolera vallas Markdown)."""
    text = (raw or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```[A-Za-z0-9_-]*\s*", "", text)
        text = re.sub(r"\s*```$", "", text).strip()
    try:
        data = json.loads(text)
    except ValueError:
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end <= start:
            raise ValueError("la respuesta no contiene un objeto JSON")
        data = json.loads(text[start:end + 1])
    if not isinstance(data, dict):
        raise ValueError("el JSON de la respuesta no es un objeto")
    return data


def _prepare_chain(task: str, config: dict[str, Any] | None) -> tuple[list[Any], float, dict[str, Any]]:
    cfg = config if config is not None else load_ai_config()
    tasks = cfg.get("tasks") or {}
    task_cfg = tasks.get(task) if isinstance(tasks, dict) else None
    if not isinstance(task_cfg, dict):
        raise AiError(f"Tarea IA no configurada: {task}")
    chain = task_cfg.get("chain") or []
    if not isinstance(chain, list) or not chain:
        raise AiError(f"Tarea IA sin cadena de proveedores: {task}")
    providers_cfg = cfg.get("providers") or {}
    if not isinstance(providers_cfg, dict):
        raise AiError("Configuración IA sin proveedores")
    return chain, float(task_cfg.get("temperature", 0.2)), providers_cfg


def _loop_chain(
    task: str,
    chain: list[Any],
    temperature: float,
    providers_cfg: dict[str, Any],
    system: str,
    user: str,
    *,
    json_mode: bool,
    transform: Any,
) -> dict[str, Any]:
    """Recorre la cadena con fallback aplicando `transform(raw)` a cada respuesta."""
    providers: dict[str, AiProvider] = {}
    errors: list[str] = []
    for entry in chain:
        pname, sep, model = str(entry).partition(":")
        pname, model = pname.strip(), model.strip()
        if not sep or not pname or not model:
            errors.append(f"{entry}: formato 'proveedor:modelo' no válido")
            continue
        pcfg = providers_cfg.get(pname)
        if not isinstance(pcfg, dict):
            errors.append(f"{pname}: proveedor no configurado")
            continue
        try:
            provider = providers.get(pname)
            if provider is None:
                provider = AiProvider(pname, pcfg)
                providers[pname] = provider
            content_user = user if not provider.redact else sanitize(user)
            raw = provider.chat(system, content_user, model, temperature, json_mode=json_mode)
            payload = transform(raw)
            logger.info("IA tarea=%s proveedor=%s modelo=%s OK", task, pname, model)
            return {"provider": pname, "model": model, **payload}
        except Exception as exc:  # noqa: BLE001 - HTTP, JSON malo, validación Pydantic...
            msg = f"{pname}:{model} -> {type(exc).__name__}: {exc}"
            errors.append(msg)
            logger.warning("IA tarea=%s eslabón falló: %s", task, msg)
            continue
    raise AiError(f"Toda la cadena '{task}' falló. Último error: {errors[-1] if errors else 'sin eslabones'}"
                  + (f" (intentos: {len(errors)})" if len(errors) > 1 else ""))


def run_task(
    task: str,
    system: str,
    user: str,
    validators: dict[str, type],
    *,
    config: dict[str, Any] | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Ejecuta la cadena de la tarea con fallback. Valida el JSON con Pydantic.

    Devuelve {"provider", "model", "validated": <objeto Pydantic>}. Sin `config`
    usa los perfiles/tareas de la BD (Admin → IA / APIs) con ajuste de ventana;
    con `config` (dict YAML, tests) usa la cadena de proveedores del dict.
    """
    if config is None:
        from ai import registry

        res = registry.execute_task(task, system, user, validators=validators, mode="json", **kwargs)
        return {
            "provider": res["provider"], "model": res["model"], "validated": res["validated"],
            "profile_id": res.get("profile_id"), "provider_kind": res.get("provider_kind"),
            "clipped": res.get("clipped", False), "notice": res.get("notice", ""),
            "max_tokens": res.get("max_tokens"), "window": res.get("window"),
        }
    chain, temperature, providers_cfg = _prepare_chain(task, config)
    schema = validators.get(task)
    if schema is None:
        raise AiError(f"Sin esquema de validación para la tarea: {task}")

    def transform(raw: str) -> dict[str, Any]:
        return {"validated": schema.model_validate(_extract_json(raw))}

    return _loop_chain(
        task, chain, temperature, providers_cfg, system, user,
        json_mode=True, transform=transform,
    )


def run_text_task(
    task: str,
    system: str,
    user: str,
    *,
    config: dict[str, Any] | None = None,
    max_length: int = 12000,
    parts: list[str] | None = None,
    part_header: str | None = None,
    on_progress: Any = None,
    progress_cb: Any = None,
    should_stop: Any = None,
    max_tokens_cap: int | None = None,
) -> dict[str, Any]:
    """Ejecuta una tarea de texto libre (sin JSON forzado) con fallback.

    Devuelve {"provider", "model", "text"} (+ `clipped`, `notice`, `pipeline`).
    Sin `config` usa los perfiles de la BD; si el prompt no cabe en la ventana
    del modelo y se pasan `parts`, hace map-reduce (pipeline) para que quepa.
    """
    if config is None:
        from ai import registry

        res = registry.execute_task(
            task, system, user, validators=None, mode="text", parts=parts, part_header=part_header,
            on_progress=on_progress, progress_cb=progress_cb, should_stop=should_stop,
            max_tokens_cap=max_tokens_cap,
        )
        return {
            "provider": res["provider"], "model": res["model"], "text": str(res["text"])[:max_length],
            "profile_id": res.get("profile_id"), "clipped": res.get("clipped", False),
            "notice": res.get("notice", ""), "pipeline": res.get("pipeline", {"used": False}),
            "max_tokens": res.get("max_tokens"), "window": res.get("window"),
        }
    chain, temperature, providers_cfg = _prepare_chain(task, config)

    def transform(raw: str) -> dict[str, Any]:
        text = (raw or "").strip()
        if not text:
            raise ValueError("respuesta vacía")
        if text.startswith("```") and text.endswith("```") and text.count("```") == 2:
            # El modelo ha envuelto la respuesta en una valla de código
            lines = text.splitlines()
            text = "\n".join(lines[1:-1]).strip() or text
        return {"text": text[:max_length]}

    return _loop_chain(
        task, chain, temperature, providers_cfg, system, user,
        json_mode=False, transform=transform,
    )


# --------------------------------------------------------------------------- análisis de campañas


def analyze_campaign(
    campaign_id: str,
    *,
    session: Any = None,
    ch: Any = None,
    config: dict[str, Any] | None = None,
) -> Any:
    """Analiza una campaña con la cadena IA, guarda AiAnalysis y la marca `analyzed` si era nueva."""
    from app.db import get_sqlite_session
    from app.models import AiAnalysis, Campaign
    from detection.correlation import build_campaign_context

    own_session = session is None
    session = session or get_sqlite_session()
    try:
        campaign = session.get(Campaign, campaign_id)
        if campaign is None:
            raise AiError(f"Campaña no encontrada: {campaign_id}")
        try:
            context = build_campaign_context(campaign_id, session=session, ch=ch)
        except Exception as exc:  # noqa: BLE001
            raise AiError(f"No se pudo construir el contexto de la campaña: {type(exc).__name__}: {exc}") from exc
        result = run_task(
            ANALYSIS_TASK,
            SYSTEM_PROMPT,
            json.dumps(context, ensure_ascii=False),
            TASK_SCHEMAS,
            config=config,
        )
        validated = result["validated"]
        if not isinstance(validated, CampaignAnalysis):
            raise AiError("La tarea de análisis no ha devuelto un CampaignAnalysis")
        payload = validated.model_dump()
        analysis = AiAnalysis(
            campaign_id=campaign_id,
            provider=str(result["provider"]),
            model=str(result["model"]),
            verdict=validated.verdict,
            confidence=float(validated.confidence),
            payload=json.dumps(payload, ensure_ascii=False),
            created_at=utcnow(),
        )
        session.add(analysis)
        # Solo pasa a "analyzed" si estaba nueva; confirmadas / FP se respetan
        if campaign.status == "new":
            campaign.status = "analyzed"
            session.add(campaign)
        session.commit()
        session.refresh(analysis)
        return analysis
    finally:
        if own_session:
            session.close()


def triage_campaigns(
    *,
    session: Any = None,
    ch: Any = None,
    limit: int = 20,
    save: bool = False,
    config: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Triaje IA de las campañas en estado `new` (prioridad 1-5 y resumen de una línea).

    Con `save=True` guarda `triage_priority`, `triage_one_liner` y `triaged_at`
    en cada campaña analizada con éxito (el resto no se toca).
    """
    from sqlmodel import select

    from app.db import get_sqlite_session
    from app.models import Campaign
    from detection.correlation import build_campaign_context

    own_session = session is None
    session = session or get_sqlite_session()
    out: list[dict[str, Any]] = []
    saved_any = False
    try:
        campaigns = list(
            session.exec(
                select(Campaign)
                .where(Campaign.status == "new")
                .order_by(Campaign.started_at.desc())
                .limit(max(1, int(limit)))
            ).all()
        )
        for campaign in campaigns:
            item: dict[str, Any] = {"campaign_id": campaign.id, "zone_id": campaign.zone_id}
            try:
                context = build_campaign_context(campaign.id, session=session, ch=ch)
                context["campaign_id"] = campaign.id
                result = run_task(
                    TRIAGE_TASK,
                    TRIAGE_SYSTEM_PROMPT,
                    json.dumps(context, ensure_ascii=False),
                    TASK_SCHEMAS,
                    config=config,
                )
                validated = result["validated"]
                if not isinstance(validated, TriageSummary):
                    raise AiError("La tarea de triaje no ha devuelto un TriageSummary")
                item.update({
                    "priority": validated.priority,
                    "one_liner": validated.one_liner,
                    "provider": result["provider"],
                    "model": result["model"],
                    "error": None,
                })
                if save:
                    campaign.triage_priority = int(validated.priority)
                    campaign.triage_one_liner = validated.one_liner[:500]
                    campaign.triaged_at = utcnow()
                    session.add(campaign)
                    saved_any = True
            except Exception as exc:  # noqa: BLE001 - una campaña no para el triaje
                logger.warning("triaje %s falló: %s", campaign.id, exc)
                item.update({"priority": None, "one_liner": "", "provider": None, "model": None, "error": str(exc)})
            out.append(item)
        if save and saved_any:
            session.commit()
        return out
    finally:
        if own_session:
            session.close()


# --------------------------------------------------------------------------- consulta ad-hoc (lenguaje natural)


def _clean_question(question: str) -> str:
    text = str(question or "").strip()
    if not text:
        raise QuestionError("Escribe una pregunta.")
    if len(text) > MAX_QUESTION_LENGTH:
        raise QuestionError(f"La pregunta es demasiado larga (máximo {MAX_QUESTION_LENGTH} caracteres).")
    return text


def build_scope_snapshot(
    session: Any,
    ch: Any,
    zone_ids: list[str] | None = None,
    *,
    days: int = SNAPSHOT_DAYS,
    now: Any = None,
) -> dict[str, Any]:
    """Resumen acotado (y solo del ámbito indicado) para responder consultas ad-hoc.

    Incluye agregados de los últimos `days` días (daily_stats), top listas de
    eventos, campañas recientes con su triaje/análisis e IoCs. Nunca sale de
    las zonas recibidas (que vienen del ámbito del usuario).
    """
    from sqlalchemy import func
    from sqlmodel import select

    from app.models import AiAnalysis, Campaign, Ioc, Tenant, Zone
    from reports.weekly import DAILY_STATS_SQL

    if ch is None:
        raise AiError("ClickHouse no disponible: no se pueden calcular los datos de la consulta.")
    days = max(1, min(int(days), 31))
    moment = ensure_utc(now or utcnow())
    today = moment.date()
    start_day = today - timedelta(days=days - 1)
    since = datetime.combine(start_day, dtime.min, tzinfo=timezone.utc)
    until_excl = datetime.combine(today + timedelta(days=1), dtime.min, tzinfo=timezone.utc)

    all_zones = list(session.exec(select(Zone).where(Zone.active == True).order_by(Zone.domain)).all())  # noqa: E712
    tenants = {t.id: t.name for t in session.exec(select(Tenant)).all()}
    wanted = set(str(z) for z in zone_ids) if zone_ids is not None else None
    selected = [z for z in all_zones if wanted is None or z.cf_zone_id in wanted]
    if not selected:
        raise AiError("No hay dominios visibles en tu ámbito para responder la consulta.")
    selected.sort(key=lambda z: (z.domain.lower(), z.cf_zone_id))
    included = selected[:MAX_SNAPSHOT_ZONES]
    zones_param = [z.cf_zone_id for z in included]
    domain_by_zone = {z.cf_zone_id: z.domain for z in all_zones}
    zone_tenant = {z.cf_zone_id: tenants.get(z.tenant_id, "") for z in included}

    day_rows = ch.query(
        DAILY_STATS_SQL,
        parameters={"day_from": start_day, "day_to": today, "zones": zones_param},
    ).result_rows or []
    stats: dict[str, dict[str, int]] = {}
    for row in day_rows:
        stats[str(row[0])] = {
            "requests": int(row[1] or 0),
            "blocked": int(row[2] or 0),
            "unique_ips": int(row[3] or 0),
            "threats": int(row[4] or 0),
        }

    ev_params = {"ts_from": ch_param(since), "ts_to": ch_param(until_excl), "zones": zones_param}
    where = (
        "FROM siem.events WHERE datetime >= {ts_from:DateTime64(3,'UTC')} "
        "AND datetime < {ts_to:DateTime64(3,'UTC')} AND zone_id IN {zones:Array(String)}"
    )

    def ev_query(select_expr: str, group_expr: str, where_extra: str = "", limit: int = 10) -> list[Any]:
        sql = (
            f"SELECT {select_expr} {where}{where_extra} GROUP BY {group_expr} "
            f"ORDER BY n DESC LIMIT {int(limit)}"
        )
        return ch.query(sql, parameters=ev_params).result_rows or []

    top_ips = [
        {"ip": str(r[0]), "eventos": int(r[1] or 0)}
        for r in ev_query("client_ip, count() AS n", "client_ip")
        if r[0]
    ]
    top_asns: list[dict[str, Any]] = []
    for r in ev_query("asn, any(asn_name) AS name, count() AS n", "asn", " AND asn != 0"):
        try:
            asn_num = int(r[0] or 0)
        except (TypeError, ValueError):
            asn_num = 0
        if asn_num > 0:
            top_asns.append({"asn": f"AS{asn_num}", "nombre": str(r[1] or ""), "eventos": int(r[2] or 0)})
    top_paths = [
        {"path": str(r[0])[:300], "eventos": int(r[1] or 0)}
        for r in ev_query("path, count() AS n", "path", " AND path != ''")
        if r[0]
    ]
    top_uas = [
        {"user_agent": str(r[0])[:300], "eventos": int(r[1] or 0)}
        for r in ev_query("user_agent, count() AS n", "user_agent", " AND user_agent != ''")
        if r[0]
    ]
    actions = {
        str(r[0] or "unknown"): int(r[1] or 0)
        for r in ev_query("action, count() AS n", "action")
    }
    countries = {
        str(r[0] or "XX"): int(r[1] or 0)
        for r in ev_query("country, count() AS n", "country")
    }

    # Campañas (solo de las zonas del ámbito)
    zone_counts = {
        str(z): int(n or 0)
        for z, n in session.exec(
            select(Campaign.zone_id, func.count()).where(Campaign.zone_id.in_(zones_param)).group_by(Campaign.zone_id)
        ).all()
    }
    zone_confirmed = {
        str(z): int(n or 0)
        for z, n in session.exec(
            select(Campaign.zone_id, func.count())
            .where(Campaign.zone_id.in_(zones_param), Campaign.status == "confirmed")
            .group_by(Campaign.zone_id)
        ).all()
    }
    campaigns = list(
        session.exec(
            select(Campaign).where(Campaign.zone_id.in_(zones_param)).order_by(Campaign.started_at.desc()).limit(10)
        ).all()
    )
    recent_campaigns: list[dict[str, Any]] = []
    for c in campaigns:
        analysis = session.exec(
            select(AiAnalysis)
            .where(AiAnalysis.campaign_id == c.id)
            .order_by(AiAnalysis.created_at.desc(), AiAnalysis.id.desc())
        ).first()
        recent_campaigns.append({
            "id": c.id,
            "dominio": domain_by_zone.get(c.zone_id, c.zone_id),
            "tenant": zone_tenant.get(c.zone_id, ""),
            "inicio": iso_z(ensure_utc(c.started_at)),
            "severidad": c.severity or "",
            "estado": c.status,
            "eventos": int(c.event_count or 0),
            "regla": c.rule_name or c.rule_id or "",
            "triaje_prioridad": c.triage_priority,
            "triaje_resumen": c.triage_one_liner or "",
            "ia_veredicto": analysis.verdict if analysis is not None else None,
        })

    ioc_rows = session.exec(select(Ioc.type, func.count()).group_by(Ioc.type)).all()
    iocs = {
        "total": sum(int(r[1] or 0) for r in ioc_rows),
        "por_tipo": {str(r[0]): int(r[1] or 0) for r in ioc_rows},
    }

    por_dominio: list[dict[str, Any]] = []
    totals = {"peticiones": 0, "bloqueos": 0, "eventos_firewall": 0, "ips_unicas": 0}
    for z in included:
        st = stats.get(z.cf_zone_id, {"requests": 0, "blocked": 0, "unique_ips": 0, "threats": 0})
        item = {
            "dominio": z.domain,
            "tenant": zone_tenant.get(z.cf_zone_id, ""),
            "peticiones": st["requests"],
            "bloqueos": st["blocked"],
            "ips_unicas": st["unique_ips"],
            "eventos_firewall": st["threats"],
            "campanas": zone_counts.get(z.cf_zone_id, 0),
            "campanas_confirmadas": zone_confirmed.get(z.cf_zone_id, 0),
        }
        totals["peticiones"] += item["peticiones"]
        totals["bloqueos"] += item["bloqueos"]
        totals["eventos_firewall"] += item["eventos_firewall"]
        totals["ips_unicas"] += item["ips_unicas"]
        por_dominio.append(item)

    scope_tenants = sorted({zone_tenant.get(z.cf_zone_id, "") for z in included if zone_tenant.get(z.cf_zone_id)})
    return {
        "generado": iso_z(moment),
        "periodo": f"{start_day.isoformat()} a {today.isoformat()} UTC (últimos {days} días)",
        "ambito": {
            "tenants": scope_tenants,
            "dominios": [z.domain for z in included],
            "dominios_mostrados": len(included),
            "dominios_totales": len(selected),
        },
        "totales_periodo": totals,
        "por_dominio": por_dominio,
        "top_ips": top_ips,
        "top_asn": top_asns,
        "top_paths": top_paths,
        "top_user_agents": top_uas,
        "acciones_waf": actions,
        "paises": countries,
        "campanas_recientes": recent_campaigns,
        "iocs": iocs,
    }


def _snapshot_parts(snapshot: dict[str, Any]) -> list[str]:
    """Divide el snapshot en bloques lógicos para el pipeline map-reduce (modelos pequeños)."""
    base = {k: snapshot.get(k) for k in ("generado", "periodo", "ambito", "pregunta", "totales_periodo", "por_dominio")}
    eventos = {k: snapshot.get(k) for k in ("top_ips", "top_asn", "top_paths", "top_user_agents", "acciones_waf", "paises")}
    campanas = {k: snapshot.get(k) for k in ("campanas_recientes", "iocs")}
    return [json.dumps(part, ensure_ascii=False) for part in (base, eventos, campanas)]


def ask_question(
    question: str,
    *,
    user: Any,
    session: Any,
    ch: Any,
    zone_ids: list[str] | None = None,
    config: dict[str, Any] | None = None,
    days: int = SNAPSHOT_DAYS,
    on_progress: Any = None,
    should_stop: Any = None,
) -> Any:
    """Responde una consulta ad-hoc en lenguaje natural sobre el ámbito del usuario.

    Valida la pregunta (`QuestionError`), construye el resumen acotado del
    ámbito, llama a la tarea `consulta_adhoc` (texto libre; con pipeline
    map-reduce si el resumen no cabe en la ventana del modelo) y guarda la
    pregunta/respuesta en `AiQuery` (historial del usuario).
    """
    from app.models import AiQuery

    text = _clean_question(question)
    try:
        snapshot = build_scope_snapshot(session, ch, zone_ids, days=days)
    except AiError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise AiError(f"No se pudo construir el resumen de datos: {type(exc).__name__}: {exc}") from exc
    snapshot["pregunta"] = text
    part_header = f"PREGUNTA DEL OPERADOR: {text}\n\nDATOS DEL SIEM (parte {{i}}/{{n}} del resumen JSON):"
    result = run_text_task(
        ASK_TASK,
        ASK_SYSTEM_PROMPT,
        json.dumps(snapshot, ensure_ascii=False),
        config=config,
        parts=_snapshot_parts(snapshot),
        part_header=part_header,
        on_progress=on_progress,
        should_stop=should_stop,
    )
    query = AiQuery(
        user_id=int(user.id) if getattr(user, "id", None) is not None else 0,
        username=str(getattr(user, "username", "") or ""),
        question=text,
        answer=str(result["text"]),
        provider=str(result["provider"]),
        model=str(result["model"]),
        created_at=utcnow(),
    )
    session.add(query)
    session.commit()
    session.refresh(query)
    return query


# --------------------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Capa IA de SIEM-LXC (análisis de campañas, triaje y consultas)")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--analyze", metavar="CAMPAIGN_ID", help="Analiza una campaña y guarda el AiAnalysis")
    group.add_argument("--triage", action="store_true", help="Triaje IA de las campañas en estado new")
    parser.add_argument("--limit", type=int, default=20, help="Máximo de campañas en --triage")
    parser.add_argument("--save", action="store_true", help="Con --triage: guarda prioridad y resumen en las campañas")
    args = parser.parse_args(argv)
    if args.save and not args.triage:
        parser.error("--save solo se puede usar con --triage")

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    load_env()
    from app.db import get_clickhouse_client, get_sqlite_session
    from app.migrations import ensure_schema

    ensure_schema()
    ch = None
    try:
        ch = get_clickhouse_client()
    except Exception as exc:  # noqa: BLE001
        logger.warning("ClickHouse no disponible: %s", exc)
    try:
        with get_sqlite_session() as session:
            if args.analyze:
                try:
                    analysis = analyze_campaign(args.analyze, session=session, ch=ch)
                except AiError as exc:
                    logger.error("Análisis IA fallido: %s", exc)
                    return 1
                print(json.dumps({
                    "campaign_id": analysis.campaign_id,
                    "provider": analysis.provider,
                    "model": analysis.model,
                    "verdict": analysis.verdict,
                    "confidence": analysis.confidence,
                    "created_at": iso_z(analysis.created_at),
                }, ensure_ascii=False))
                return 0
            results = triage_campaigns(session=session, ch=ch, limit=args.limit, save=args.save)
            print(json.dumps(results, ensure_ascii=False, indent=2))
            return 0 if all(not r.get("error") for r in results) else 1
    finally:
        close = getattr(ch, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(main())
