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
from ai.schemas import (
    CampaignAnalysis,
    ChatReply,
    ChunkExtraction,
    OsintReport,
    TriageSummary,
)
from app.timeutils import ch_param, ensure_utc, iso_z, utcnow
from config_loader import BASE_DIR, load_env

logger = logging.getLogger("siem.ai")

ANALYSIS_TASK = "analisis_profundo"
TRIAGE_TASK = "triage_diario"
ASK_TASK = "consulta_adhoc"
MAX_QUESTION_LENGTH = 1000
SNAPSHOT_DAYS = 7
MAX_SNAPSHOT_ZONES = 50
EXTRACT_TASK = "extraccion_indicadores"
OSINT_TASK = "osint_campania"
CHAT_TASK = "chat_campania"
TASK_SCHEMAS: dict[str, type] = {
    ANALYSIS_TASK: CampaignAnalysis,
    EXTRACT_TASK: ChunkExtraction,
    OSINT_TASK: OsintReport,
    CHAT_TASK: ChatReply,
    TRIAGE_TASK: TriageSummary,
}

EXTRACT_SYSTEM_PROMPT = """Eres un analista SOC especializado en extraer indicadores de logs de firewall/WAF.
Recibirás un trozo de la evidencia de una campaña (JSON): agregados o eventos crudos.
Extrae la MÁXIMA información útil y verificable, sin inventar nada:

1. Indicadores observados en los logs: IPs, ASNs, países, dominios, paths, user-agents,
   métodos, acciones WAF. Usa SOLO valores que aparezcan en el trozo.
2. Para cada indicador: tipo (ip, asn, domain, path, user_agent, country, method, other),
   valor exacto, rol probable (scanner_ip, target_path, user_agent, benign_infra, unknown),
   conteo si aparece en los datos, confianza 0-1, etiquetas y notas.
   Marca suggested_ioc=true solo si realmente es candidato a bloqueo/detección (no ASN/UA legítimos obvios).
3. Comportamiento observable: cadencia, concentración de paths, UA raro, rotación de IPs/ASN,
   patrones de enumeración, etc., siempre con cifras del trozo.
4. Limitaciones: si faltan method/status/cuerpo, dilo; no los inventes.

Responde EXCLUSIVAMENTE con UN objeto JSON válido (sin texto antes/después ni vallas de código):
{"summary": "texto", "indicators": [{"type": "ip|asn|domain|path|user_agent|country|method|other", "value": "texto", "role": "texto", "count": 0, "first_seen": "", "last_seen": "", "confidence": 0.0, "source": "logs", "tags": [], "suggested_ioc": false, "notes": ""}], "behaviors": ["texto"], "evidence": [{"claim": "texto", "evidence": "texto", "confidence": 0.0, "source": "logs"}], "limitations": ["texto"]}"""

OSINT_SYSTEM_PROMPT = """Eres un analista de threat intelligence. Recibirás indicadores extraídos de una campaña
(JSON) y tienes disponible la herramienta web_search del servidor para buscar en internet.
Objetivo: saber si esos indicadores se han utilizado en campañas o escáneres conocidos.

Reglas:
- Usa web_search (máximo 6 búsquedas) con consultas específicas: path exacto + dominio/palabra clave,
  fragmento de user-agent, IP + ASN, ASN + abuso. No incluyas nombres de tenant ni datos internos.
- Basa cada afirmación en una fuente con URL. Si no encuentras fuente, no lo presentes como verificado.
- Un hallazgo debe indicar el indicador, la consulta, el resumen, source_url, source_title, fecha si se
  conoce, known_campaign si se identifica una campaña concreta, confidence 0-1 y verified=true solo si
  hay source_url que lo respalde.
- Separa hechos con fuente de hipótesis; si la búsqueda no devuelve nada relevante, dilo.

Responde EXCLUSIVAMENTE con JSON válido:
{status:"ok", queries:[texto], findings:[{indicator, query, summary, source_url, source_title, date, known_campaign, confidence, verified}], known_campaigns:[{name, confidence, evidence, source_url}], summary, limitations:[texto]}"""

CHAT_SYSTEM_PROMPT = """Eres un analista de ciberseguridad blue team senior. Mantienes una conversación con un analista
para ampliar el análisis de una campaña concreta de su SIEM.

Recibirás un JSON con: pregunta, informe_actual (último análisis), indicadores_extraidos, osint,
historial (mensajes anteriores) y logs_relevantes recuperados de ClickHouse para esta pregunta.

Reglas:
- Responde en español, claro y útil (Markdown básico: párrafos, listas, **negrita**, `código`).
- Usa SOLO los datos del JSON (logs, informe, indicadores, OSINT, historial). Si no hay datos suficientes,
  dilo explícitamente; no inventes cifras ni indicadores.
- Cita cifras y valores concretos cuando existan (IPs, paths, user-agents, ASNs, eventos).
- Cada afirmación debe distinguir si viene de logs, informe previo u OSINT.
- Si el analista pide datos concretos en forma de tabla o listado (p. ej. «dame las IPs con más de
  100 eventos», «lista los user-agents por frecuencia»), rellena además data_table con
  {title, columns: [texto], rows: [[texto, ...]]} usando SOLO datos del JSON (hasta 30 columnas
  y 200 filas); en answer resumen la tabla en 1-2 frases y no repitas fila a fila.
- No modifiques ni borres conclusiones anteriores: si tu respuesta contradice o matiza algo dicho antes,
  pon contradicts_previous=true y explica la corrección en correction_note (el sistema añadirá el matiz
  como mensaje nuevo sin borrar lo anterior).
- sources: URLs o referencias internas (ej. "logs ClickHouse", "informe", "OSINT <url>") que respalden la respuesta.

Responde EXCLUSIVAMENTE con UN único objeto JSON {...} (nunca un array [...]), sin vallas ni texto extra:
{answer, contradicts_previous: bool, correction_note, sources: [texto], data_table: {title, columns: [texto], rows: [[texto]]} | null}"""

SYSTEM_PROMPT = """Eres el ANALISTA FINAL de la campaña (NO eres el extractor). Devuelve SIEMPRE un ÚNICO objeto JSON
{...} con el esquema de abajo; NUNCA devuelvas un indicador suelto ({"type": "ip", ...}) ni un array [...] de indicadores.
Recibirás un JSON con la evidencia de una campaña (logs agregados, indicadores extraídos y hallazgos OSINT con fuentes).
Redacta un INFORME COMPLETO y útil para un analista SOC, basado en evidencia:

1. `summary`: resumen ejecutivo breve de qué ha pasado y qué indica.
2. `verdict` (malicious_scan | brute_force | credential_stuffing | recon | benign | unknown),
   `confidence` (0-1), `campaign_type` (snake_case), `severity` (baja|media|alta|critica),
   `false_positive_risk` (bajo|medio|alto).
3. `indicators`: tabla estructurada de indicadores observados (tipo, valor, rol, conteo, confianza,
   fuente logs/osint, etiquetas, suggested_ioc). Incluye IPs, ASNs, user-agents, paths y países relevantes.
4. `observed_evidence`: afirmaciones concretas con su evidencia y cifras (no frases genéricas).
5. `known_campaigns` y `osint_findings`: solo hallazgos OSINT con URL/fecha; si no hay OSINT, vacíos.
   `osint_status`: ok | unavailable | error | skipped.
6. `mitre_attack` (IDs) y `mitre_details` (id, tactic, evidence) justificados con la evidencia.
7. `framework_similarity`: similitud con ARTEX, Cairn, HexStrike, PentAGI, Agent Zero o escáneres
   clásicos SOLO si hay evidencia (UA, paths, rotación ASN, cadencia).
8. `ioc_candidates`: indicadores accionables para bloquear/vigilar (type, value, confidence, reason).
9. `hunting_ideas`: consultas o comprobaciones concretas que el analista puede hacer.
10. `recommended_actions`: acciones concretas priorizadas.
11. `narrative`: explicación en español en Markdown (párrafos, listas, **negrita**, `código`) con
    hipótesis claramente separadas de los hechos y sin inventar nada.
12. `limitations`: qué no se puede saber con los logs disponibles (p. ej. method/status/cuerpo ausentes).

Usa `coverage` con la cobertura de eventos/trozos recibida. Si la evidencia es insuficiente, verdict="unknown".
Responde EXCLUSIVAMENTE con UN único objeto JSON {...} (nunca un array [...]), sin texto antes/después ni vallas,
con todos los campos anteriores (los de texto en español). Importante: `framework_similarity` DEBE ser un objeto
{"matches": ["nombre"], "evidence": "texto"}, nunca un string suelto.
Los elementos de `indicators`, `observed_evidence`, `mitre_details` e `ioc_candidates` van DENTRO del objeto:
responder con un indicador suelto ({"type": "ip", ...}) o con una lista de indicadores como respuesta completa
se rechaza. La respuesta correcta SIEMPRE empieza por {"verdict": ...}.

EJEMPLO DE FORMA (copia SOLO esta estructura; los valores son ejemplos, sustitúyelos por los reales;
en tu respuesta rellena las listas que apliquen): 
{"verdict":"recon","confidence":0.7,"campaign_type":"scanner_web","severity":"media","false_positive_risk":"bajo",
 "summary":"Una frase de resumen en español.",
 "narrative":"## Resumen\nTexto en Markdown con la explicación.",
 "indicators":[],"observed_evidence":[],"mitre_attack":[],"mitre_details":[],
 "framework_similarity":{"matches":[],"evidence":""},
 "ioc_candidates":[],"hunting_ideas":[],"recommended_actions":[],"limitations":[],
 "known_campaigns":[],"osint_findings":[],"osint_status":"skipped","coverage":{}}
Si devuelves una lista [...] o un elemento de las listas como respuesta, se rechaza."""

STRICT_ANALYST_SUFFIX = """

MODO ESTRICTO (la respuesta anterior no cumplió el contrato del analista):
- Devuelve UN objeto con la forma EXACTA de "plantilla_respuesta" del mensaje del usuario.
- Empieza obligatoriamente por {"verdict": ...}; las claves obligatorias son verdict, campaign_type,
  severity, narrative y false_positive_risk.
- NUNCA respondas con una lista [...] ni con un indicador suelto ({"type": "ip", ...}).
- Si no puedes deducir algo, usa verdict "unknown" y rellena narrative con lo que sí consta."""

TRIAGE_SYSTEM_PROMPT = """Eres un analista de ciberseguridad blue team senior. Recibirás el contexto
agregado de una campaña detectada por un SIEM (JSON). Priorízala para triaje:

Responde EXCLUSIVAMENTE con JSON válido con este esquema:
{campaign_id, priority, one_liner}

- campaign_id: el mismo del contexto
- priority: entero de 1 (máxima urgencia) a 5 (ruido probable)
- one_liner: resumen en una frase en español
Basa la prioridad solo en la evidencia del contexto; si es insuficiente, sé
conservador (prioridad 4-5)."""


CUSTOM_REPORT_SYSTEM_PROMPT = """Eres un analista de ciberseguridad blue team senior. Generas un informe
de campaña A MEDIDA siguiendo las INSTRUCCIONES del analista.

Recibirás un JSON con: instrucciones, campaña (id, dominio, tenant, ventana, reglas), evidencia
(agregados, IPs, ASNs, paths, user-agents, timeline, historial, cobertura) y, si existen,
indicadores extraídos y OSINT.

Reglas:
- Sigue las instrucciones del analista al pie de la letra (formato, destinatario, qué incluir/omitir).
- Usa SOLO los datos del JSON; no inventes cifras, IPs ni campañas. Cita valores concretos.
- Escribe en español, en Markdown (## encabezados, listas, **negrita**, `código`, tablas |…| si ayudan).
- Si un dato pedido no está en la evidencia, dilo explícitamente como limitación al final.
- No incluyas secretos, tokens ni datos de otros tenants.
- Devuelve SOLO el informe en Markdown, sin vallas de código alrededor ni preámbulos."""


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
    from ai.transport import extract_json_block

    try:
        data = extract_json_block(raw)
    except ValueError as exc:
        raise ValueError("la respuesta no contiene un objeto JSON") from exc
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
            "tools_used": bool(res.get("tools_used", False)),
            "repair_attempts": int(res.get("repair_attempts", 0) or 0),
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
    use_osint: bool = True,
    progress_cb: Any = None,
    should_stop: Any = None,
) -> Any:
    """Pipeline de agentes de una campaña: evidencia → extractor → OSINT → informe.

    Guarda `AiAnalysis` y marca la campaña `analyzed` si estaba `new`. Mantiene la
    firma histórica `(campaign_id, session, ch, config)` para la web/API/CLI/tests.
    """
    from app.db import get_sqlite_session
    from ai import agents

    own_session = session is None
    session = session or get_sqlite_session()
    try:
        return agents.analyze_campaign(
            campaign_id, session=session, ch=ch, config=config, use_osint=use_osint,
            progress_cb=progress_cb, should_stop=should_stop,
        )
    finally:
        if own_session:
            try:
                session.close()
            except Exception:  # noqa: BLE001
                pass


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
