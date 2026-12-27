"""Tareas IA: cadenas de proveedores con fallback, validación Pydantic y análisis de campañas.

Flujo de análisis de una campaña (spec §10):
    build_campaign_context(campaign_id)
      -> run_task("analisis_profundo", SYSTEM_PROMPT, json.dumps(contexto), validators)
      -> guardar AiAnalysis en SQLite (status de la campaña: new -> analyzed)
      -> visible en la consola.

Uso manual:
    python -m ai.router --analyze CMP_ID
    python -m ai.router --triage
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from pathlib import Path
from typing import Any

import yaml

from ai.client import AiProvider
from ai.sanitizer import sanitize
from ai.schemas import CampaignAnalysis, TriageSummary
from app.timeutils import iso_z, utcnow
from config_loader import BASE_DIR, load_env

logger = logging.getLogger("siem.ai")

ANALYSIS_TASK = "analisis_profundo"
TRIAGE_TASK = "triage_diario"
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


class AiError(RuntimeError):
    """No se pudo obtener una salida IA válida (cadena agotada, contexto, etc.)."""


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


def run_task(
    task: str,
    system: str,
    user: str,
    validators: dict[str, type],
    *,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Ejecuta la cadena de la tarea con fallback. Valida el JSON con Pydantic.

    Devuelve {"provider", "model", "validated": <objeto Pydantic>}. Si un
    proveedor falla (red/HTTP), devuelve JSON inválido o no pasa la validación,
    prueba el siguiente de la cadena. Los proveedores con `redact` reciben el
    contexto saneado (IPs enmascaradas).
    """
    cfg = config if config is not None else load_ai_config()
    tasks = cfg.get("tasks") or {}
    task_cfg = tasks.get(task) if isinstance(tasks, dict) else None
    if not isinstance(task_cfg, dict):
        raise AiError(f"Tarea IA no configurada: {task}")
    chain = task_cfg.get("chain") or []
    if not isinstance(chain, list) or not chain:
        raise AiError(f"Tarea IA sin cadena de proveedores: {task}")
    schema = validators.get(task)
    if schema is None:
        raise AiError(f"Sin esquema de validación para la tarea: {task}")
    temperature = float(task_cfg.get("temperature", 0.2))
    providers_cfg = cfg.get("providers") or {}
    if not isinstance(providers_cfg, dict):
        raise AiError("Configuración IA sin proveedores")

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
            raw = provider.chat(system, content_user, model, temperature, json_mode=True)
            data = _extract_json(raw)
            validated = schema.model_validate(data)
            logger.info("IA tarea=%s proveedor=%s modelo=%s OK", task, pname, model)
            return {"provider": pname, "model": model, "validated": validated}
        except Exception as exc:  # noqa: BLE001 - HTTP, JSON malo, validación Pydantic...
            msg = f"{pname}:{model} -> {type(exc).__name__}: {exc}"
            errors.append(msg)
            logger.warning("IA tarea=%s eslabón falló: %s", task, msg)
            continue
    raise AiError(f"Toda la cadena '{task}' falló. Último error: {errors[-1] if errors else 'sin eslabones'}"
                  + (f" (intentos: {len(errors)})" if len(errors) > 1 else ""))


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
    config: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Triaje IA de las campañas en estado `new` (prioridad 1-5 y resumen de una línea)."""
    from sqlmodel import select

    from app.db import get_sqlite_session
    from app.models import Campaign
    from detection.correlation import build_campaign_context

    own_session = session is None
    session = session or get_sqlite_session()
    out: list[dict[str, Any]] = []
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
            except Exception as exc:  # noqa: BLE001 - una campaña no para el triaje
                logger.warning("triaje %s falló: %s", campaign.id, exc)
                item.update({"priority": None, "one_liner": "", "provider": None, "model": None, "error": str(exc)})
            out.append(item)
        return out
    finally:
        if own_session:
            session.close()


# --------------------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Capa IA de SIEM-LXC (análisis de campañas y triaje)")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--analyze", metavar="CAMPAIGN_ID", help="Analiza una campaña y guarda el AiAnalysis")
    group.add_argument("--triage", action="store_true", help="Triaje IA de las campañas en estado new")
    parser.add_argument("--limit", type=int, default=20, help="Máximo de campañas en --triage")
    args = parser.parse_args(argv)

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
            results = triage_campaigns(session=session, ch=ch, limit=args.limit)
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
