"""Agentes pequeños y específicos para el análisis de campañas (v0.0.0.9).

- `extractor_indicadores`: extrae indicadores/observables de los logs por trozos
  que caben en la ventana del modelo (map) y fusiona de forma determinista.
- `osint_web`: busca indicadores en internet con la herramienta `web_search`
  de Unsloth Desktop (solo perfiles locales con `web_search` activo) y devuelve
  hallazgos con fuentes.
- `analista_campana`: sintetiza evidencia de logs + extracción + OSINT en el
  informe `CampaignAnalysis` ampliado.
- `chat_campana`: responde consultas del analista con contexto acotado y
  append-only (nunca modifica mensajes anteriores; marca correcciones/matices).

El pipeline `analyze_campaign()` orquesta extractor → OSINT (opcional) → analista.
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any, Callable

from sqlmodel import select

from ai import chunker, registry
from ai.transport import is_public_provider, is_timeout_or_context_error
from ai.schemas import (
    CampaignAnalysis,
    ChatReply,
    ChunkExtraction,
    Indicator,
    OsintReport,
)
from app.timeutils import iso_z, utcnow

logger = logging.getLogger("siem.ai.agents")

MAX_CHUNKS = 60
MAX_CHAT_QUESTION_LENGTH = 2000
MAX_CHAT_LOGS = 60
OSINT_MAX_INDICATORS = 30
MAX_CUSTOM_INSTRUCTIONS = 4000

AGENTS_CATALOG: list[dict[str, Any]] = [
    {
        "id": "extractor_indicadores",
        "label": "Extraer indicadores",
        "description": "Lee los logs de la campaña por trozos y extrae IPs, ASNs, paths, user-agents, países y comportamiento observable.",
        "task": "extraccion_indicadores",
        "uses_search": False,
    },
    {
        "id": "osint_web",
        "label": "Buscar en campañas conocidas",
        "description": "Busca los indicadores extraídos en internet (Unsloth web_search) y devuelve hallazgos con URL y fecha.",
        "task": "osint_campania",
        "uses_search": True,
    },
    {
        "id": "analista_campana",
        "label": "Generar informe",
        "description": "Sintetiza toda la evidencia en un informe estructurado para analistas (indicadores, MITRE, acciones, limitaciones).",
        "task": "analisis_profundo",
        "uses_search": False,
    },
    {
        "id": "informe_personalizado",
        "label": "Informe a medida",
        "description": "Genera un informe Markdown siguiendo tus instrucciones libres (destinatario, formato, qué incluir u omitir) con la evidencia de la campaña.",
        "task": "informe_a_medida",
        "uses_search": False,
    },
]
AGENTS_BY_ID = {a["id"]: a for a in AGENTS_CATALOG}


class AgentError(RuntimeError):
    """Error de configuración/entrada de un agente."""


def list_agents() -> list[dict[str, Any]]:
    return [dict(a) for a in AGENTS_CATALOG]


# --------------------------------------------------------------------------- utilidades


def _emit(progress_cb: Callable[..., Any] | None, phase: str | None = None, done: int | None = None,
          total: int | None = None, percent: int | None = None) -> None:
    if progress_cb is None:
        return
    try:
        progress_cb(phase=phase, done=done, total=total, percent=percent)
    except TypeError:
        try:
            progress_cb(phase, done, total, percent)
        except Exception:  # noqa: BLE001
            pass
    except Exception:  # noqa: BLE001
        pass


def _check_stop(should_stop: Callable[[], bool] | None) -> None:
    if should_stop is not None:
        try:
            if should_stop():
                raise registry._ai_error("Trabajo de IA cancelado.")
        except Exception as exc:  # noqa: BLE001
            if "cancelado" in str(exc).lower():
                raise


def _task_profiles(session: Any, task: str) -> list[Any]:
    return list(registry.task_config(session, task)["profiles"])


def _task_input_budget(session: Any, task: str, system: str, max_output: int) -> int:
    """Presupuesto de entrada usando la menor ventana/tope de la cadena (garantía)."""
    profiles = _task_profiles(session, task)
    windows: list[int] = []
    for profile in profiles:
        win = chunker.effective_window(registry.profile_window_tokens(profile))
        cap = int(getattr(profile, "max_input_tokens", 0) or 0)
        if cap > 0:
            win = min(win, cap)
        windows.append(win)
    window = min(windows) if windows else chunker.effective_window(0)
    return chunker.input_budget(window, system, max_output)


def _chain_supports_web_search(session: Any, task: str) -> bool:
    for profile in _task_profiles(session, task):
        if (
            bool(getattr(profile, "web_search", False))
            and profile.provider in ("custom", "ollama")
            and not is_public_provider(profile.provider, profile.api_url)
        ):
            return True
    return False


def _run_json_task(
    task: str,
    system: str,
    user: str,
    schema: type,
    *,
    session: Any,
    config: dict[str, Any] | None = None,
    server_tools: list[str] | None = None,
    require_tools: bool = False,
    max_tokens_cap: int | None = None,
    should_stop: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    from ai import router as ai_router

    _check_stop(should_stop)
    result = ai_router.run_task(
        task, system, user, {task: schema}, config=config, session=session,
        max_tokens_cap=max_tokens_cap, should_stop=should_stop,
        server_tools=server_tools, require_tools=require_tools,
    )
    return result


def _parse_json(text: str) -> dict[str, Any]:
    try:
        data = json.loads(text or "{}")
        return data if isinstance(data, dict) else {}
    except (TypeError, ValueError):
        return {}


def save_artifact(
    session: Any,
    campaign_id: str,
    agent_id: str,
    payload: dict[str, Any],
    *,
    provider: str = "",
    model: str = "",
) -> Any:
    from app.models import AgentArtifact

    artifact = AgentArtifact(
        campaign_id=campaign_id,
        agent_id=agent_id,
        provider=str(provider or ""),
        model=str(model or ""),
        payload=json.dumps(payload, ensure_ascii=False),
        created_at=utcnow(),
    )
    session.add(artifact)
    session.commit()
    session.refresh(artifact)
    return artifact


def latest_artifact(session: Any, campaign_id: str, agent_id: str) -> Any | None:
    from app.models import AgentArtifact

    return session.exec(
        select(AgentArtifact)
        .where(AgentArtifact.campaign_id == campaign_id, AgentArtifact.agent_id == agent_id)
        .order_by(AgentArtifact.created_at.desc(), AgentArtifact.id.desc())
    ).first()


def artifact_payload(artifact: Any | None) -> dict[str, Any]:
    if artifact is None:
        return {}
    return _parse_json(getattr(artifact, "payload", "") or "{}")


def _artifact_ref(artifact: Any | None) -> dict[str, Any] | None:
    if artifact is None:
        return None
    return {
        "id": artifact.id, "provider": artifact.provider, "model": artifact.model,
        "created_at": iso_z(artifact.created_at) if artifact.created_at else None,
        "payload": artifact_payload(artifact),
    }


# --------------------------------------------------------------------------- evidencia / merge


def _get_evidence(campaign_id: str, session: Any, ch: Any) -> dict[str, Any]:
    from detection.correlation import build_campaign_evidence

    try:
        return build_campaign_evidence(campaign_id, session=session, ch=ch)
    except Exception as exc:  # noqa: BLE001
        raise registry._ai_error(
            f"No se pudo construir el contexto/evidencia de la campaña: {type(exc).__name__}: {exc}"
        ) from exc


def merge_extractions(parts: list[ChunkExtraction]) -> dict[str, Any]:
    """Fusión determinista de las salidas del extractor de todos los trozos."""
    indicators: dict[tuple[str, str], dict[str, Any]] = {}
    behaviors: list[str] = []
    evidence: list[dict[str, Any]] = []
    limitations: list[str] = []
    for part in parts:
        for ind in part.indicators:
            if not ind.value:
                continue
            key = (ind.type, ind.value.lower())
            cur = indicators.get(key)
            if cur is None:
                indicators[key] = {
                    "type": ind.type, "value": ind.value, "role": ind.role or "unknown",
                    "count": int(ind.count or 0), "first_seen": ind.first_seen, "last_seen": ind.last_seen,
                    "confidence": float(ind.confidence or 0), "source": ind.source or "logs",
                    "tags": list(dict.fromkeys(ind.tags or [])), "suggested_ioc": bool(ind.suggested_ioc),
                    "notes": ind.notes or "",
                }
            else:
                cur["count"] = int(cur["count"]) + int(ind.count or 0) if (cur["count"] or ind.count) else 0
                cur["confidence"] = max(float(cur["confidence"]), float(ind.confidence or 0))
                cur["suggested_ioc"] = bool(cur["suggested_ioc"] or ind.suggested_ioc)
                cur["tags"] = list(dict.fromkeys(list(cur["tags"]) + list(ind.tags or [])))
                if ind.role and ind.role != "unknown" and (cur["role"] == "unknown" or len(ind.role) > len(cur["role"])):
                    cur["role"] = ind.role
                if ind.first_seen and (not cur["first_seen"] or ind.first_seen < cur["first_seen"]):
                    cur["first_seen"] = ind.first_seen
                if ind.last_seen and (not cur["last_seen"] or ind.last_seen > cur["last_seen"]):
                    cur["last_seen"] = ind.last_seen
                if ind.notes and ind.notes not in cur["notes"]:
                    cur["notes"] = (cur["notes"] + " | " + ind.notes).strip(" |")[:2000]
        for item in (part.behaviors or []):
            text = str(item).strip()
            if text and text not in behaviors:
                behaviors.append(text[:1000])
        for ev in (part.evidence or []):
            key_ev = (ev.claim, ev.evidence)
            if not (key_ev[0] or key_ev[1]):
                continue
            if not any((e.get("claim"), e.get("evidence")) == key_ev for e in evidence):
                evidence.append({"claim": ev.claim, "evidence": ev.evidence,
                                 "confidence": ev.confidence, "source": ev.source or "logs"})
        for lim in (part.limitations or []):
            text = str(lim).strip()
            if text and text not in limitations:
                limitations.append(text[:1000])
    ordered = sorted(indicators.values(), key=lambda x: (-int(bool(x.get("suggested_ioc"))), -float(x.get("confidence") or 0), -int(x.get("count") or 0), x["type"], x["value"]))
    return {
        "indicators": ordered[:500],
        "behaviors": behaviors[:120],
        "evidence": evidence[:150],
        "limitations": limitations[:60],
    }


# --------------------------------------------------------------------------- agente extractor


def _event_for_chunk(event: dict[str, Any], compact: bool = False) -> dict[str, Any]:
    if not compact:
        return dict(event)
    return {
        "dt": event.get("datetime", ""), "ip": event.get("ip", ""), "asn": event.get("asn", 0),
        "path": str(event.get("path", ""))[:160], "ua": str(event.get("user_agent", ""))[:160],
        "action": event.get("action", ""), "country": event.get("country", ""),
    }


def _build_extraction_chunks(evidence: dict[str, Any], system: str, budget: int) -> list[dict[str, Any]]:
    """Construye trozos que caben en `budget` tokens (agregados + eventos crudos)."""
    meta_base = {
        "campaign_id": evidence.get("campaign_id"), "zone": evidence.get("zone"),
        "tenant": evidence.get("tenant"), "window": evidence.get("window"),
        "rules": evidence.get("rules"), "events_total": evidence.get("events_total"),
        "sample_strategy": evidence.get("sample_strategy"),
        "limitations": evidence.get("limitations", []),
    }
    # Margen para chunk_index/chunk_total que se añaden al enviar cada trozo.
    budget = max(96, int(budget) - 32)
    chunks: list[dict[str, Any]] = []
    # 1) bloque de agregados (top listas con conteos y timeline)
    aggregates = {
        "events": evidence.get("events_total"),
        "unique_ips": evidence.get("unique_ips"),
        "ips": (evidence.get("ips") or [])[:80],
        "asns": (evidence.get("asns") or [])[:20],
        "paths": (evidence.get("paths_detail") or [])[:50],
        "user_agents": (evidence.get("user_agents_detail") or [])[:50],
        "waf_actions": evidence.get("waf_actions"),
        "geo": evidence.get("geo"),
        "methods": evidence.get("methods"),
        "timeline": (evidence.get("timeline") or [])[:120],
        "ioc_matches": evidence.get("ioc_matches"),
        "related_zones": evidence.get("related_events_same_tenant_other_zones"),
        "campaign_history": (evidence.get("campaign_history") or [])[:80],
    }
    agg_payload = {"kind": "aggregates", "meta": meta_base, "aggregates": aggregates}
    agg_text = json.dumps(agg_payload, ensure_ascii=False)
    if chunker.estimate_tokens(agg_text) <= budget:
        chunks.append(agg_payload)
    else:
        # Trocea el JSON de agregados en bloques de texto que caben en la ventana.
        for piece in chunker.split_text(agg_text, budget):
            chunks.append({"kind": "aggregates_text", "meta": meta_base, "text": piece})

    # 2) eventos crudos en trozos
    raw_events = list(evidence.get("raw_events") or [])
    if raw_events:
        compact = False
        while True:
            events_for_pack = [_event_for_chunk(ev, compact) for ev in raw_events]
            meta_tokens = chunker.estimate_tokens(json.dumps(meta_base, ensure_ascii=False)) + 64
            ev_budget = max(96, budget - meta_tokens)
            packed = chunker.pack_items(events_for_pack, ev_budget)
            if len(packed) <= MAX_CHUNKS or compact:
                break
            # demasiados trozos: compactar eventos y recalcular
            compact = True
        # verificar que cada trozo cabe de verdad (si no, partir)
        final_event_chunks: list[list[dict[str, Any]]] = []
        for chunk in packed:
            final_event_chunks.extend(_split_event_chunk(chunk, meta_base, budget))
        for idx, chunk in enumerate(final_event_chunks):
            if idx >= MAX_CHUNKS:
                break
            chunks.append({"kind": "events", "meta": meta_base, "events": chunk})
        if len(final_event_chunks) > MAX_CHUNKS:
            chunks.append({"kind": "truncated", "meta": meta_base,
                           "note": f"Se analizaron {MAX_CHUNKS} de {len(final_event_chunks)} trozos de eventos por límite de coste."})
    return chunks


def _split_event_chunk(chunk: list[dict[str, Any]], meta: dict[str, Any], budget: int) -> list[list[dict[str, Any]]]:
    payload = json.dumps({"kind": "events", "meta": meta, "events": chunk}, ensure_ascii=False)
    if len(chunk) <= 1 or chunker.estimate_tokens(payload) <= budget:
        if len(chunk) == 1 and chunker.estimate_tokens(payload) > budget:
            # Un solo evento no cabe: recortar campos largos al mínimo
            ev = dict(chunk[0])
            for k in ("path", "ua", "user_agent", "asn_name"):
                if k in ev:
                    ev[k] = str(ev.get(k) or "")[:120]
            return [[ev]]
        return [chunk]
    mid = len(chunk) // 2
    return _split_event_chunk(chunk[:mid], meta, budget) + _split_event_chunk(chunk[mid:], meta, budget)


def save_error_artifact(
    session: Any,
    campaign_id: str,
    agent_id: str,
    reason: str,
    *,
    warnings: list[str] | None = None,
    coverage: dict[str, Any] | None = None,
    limitations: list[str] | None = None,
) -> Any:
    """Guarda un artefacto con estado error para que la UI/OSINT muestren el motivo real."""
    payload = {
        "status": "error",
        "reason": str(reason or "error desconocido")[:2000],
        "warnings": list(warnings or [])[:40],
        "limitations": list(limitations or [])[:40],
        "coverage": dict(coverage or {}),
        "indicators": [], "behaviors": [], "evidence": [],
        "queries": [], "findings": [], "known_campaigns": [], "summary": "",
        "provider": "", "model": "",
    }
    return save_artifact(session, campaign_id, agent_id, payload)


def _split_extraction_chunk(chunk: dict[str, Any]) -> list[dict[str, Any]]:
    """Parte un trozo fallido en dos mitades (una sola vez) para reintentar por timeout/contexto."""
    kind = chunk.get("kind")
    if kind == "events":
        events = list(chunk.get("events") or [])
        if len(events) < 2:
            return []
        mid = len(events) // 2
        return [
            {**chunk, "events": events[:mid], "split": "a"},
            {**chunk, "events": events[mid:], "split": "b"},
        ]
    if kind == "aggregates":
        agg = dict(chunk.get("aggregates") or {})
        first: dict[str, Any] = {}
        second: dict[str, Any] = {}
        splittable = False
        for key, value in agg.items():
            if isinstance(value, list) and len(value) >= 2:
                mid = len(value) // 2
                first[key] = value[:mid]
                second[key] = value[mid:]
                splittable = True
            else:
                first[key] = value
                second[key] = value
        if not splittable:
            return []
        return [
            {**chunk, "aggregates": first, "split": "a"},
            {**chunk, "aggregates": second, "split": "b"},
        ]
    if kind == "aggregates_text":
        halves = chunker.split_text_half(str(chunk.get("text") or ""))
        if len(halves) == 2:
            return [
                {**chunk, "text": halves[0], "split": "a"},
                {**chunk, "text": halves[1], "split": "b"},
            ]
    return []


def run_extractor(
    campaign_id: str,
    *,
    session: Any,
    ch: Any,
    config: dict[str, Any] | None = None,
    evidence: dict[str, Any] | None = None,
    progress_cb: Callable[..., Any] | None = None,
    should_stop: Callable[[], bool] | None = None,
    allow_failure: bool = False,
) -> Any:
    """Ejecuta el agente extractor por trozos, fusiona y guarda `agent_artifact`.

    Si todos los trozos fallan guarda un artefacto `status="error"` y lanza AiError,
    salvo `allow_failure=True` (el pipeline sigue y OSINT ve el motivo real).
    """
    from ai import router as ai_router

    ev = evidence if evidence is not None else _get_evidence(campaign_id, session, ch)
    system = ai_router.EXTRACT_SYSTEM_PROMPT
    # Salida acotada (512; el reintento reparador llega a ~768): reduce timeouts en GPU pequeña.
    budget = _task_input_budget(session, "extraccion_indicadores", system, 512)
    chunks = _build_extraction_chunks(ev, system, budget)
    if not chunks:
        chunks = [{"kind": "aggregates", "meta": {"campaign_id": campaign_id}, "aggregates": {}}]
    total = len(chunks)
    parts: list[ChunkExtraction] = []
    warnings: list[str] = []
    failed = 0
    ok_chunks = 0
    splits = 0
    provider = model = ""
    calls = 0
    repair_attempts = 0

    def _call_chunk(payload: dict[str, Any]) -> dict[str, Any]:
        user_text = json.dumps(payload, ensure_ascii=False)
        return _run_json_task(
            "extraccion_indicadores", system, user_text, ChunkExtraction,
            session=session, config=config, max_tokens_cap=512, should_stop=should_stop,
        )

    def _accept(res: dict[str, Any]) -> None:
        nonlocal provider, model, repair_attempts, calls
        parts.append(res["validated"])  # type: ignore[arg-type]
        provider = str(res.get("provider") or provider)
        model = str(res.get("model") or model)
        repair_attempts += int(res.get("repair_attempts", 0) or 0)
        calls += 1

    for idx, chunk in enumerate(chunks, start=1):
        _check_stop(should_stop)
        _emit(progress_cb, "extrayendo", idx - 1, total, 10 + int(45 * (idx - 1) / max(1, total)))
        chunk_payload = dict(chunk)
        chunk_payload["chunk_index"] = idx
        chunk_payload["chunk_total"] = total
        try:
            _accept(_call_chunk(chunk_payload))
            ok_chunks += 1
        except Exception as exc:  # noqa: BLE001 - un trozo fallido no para el resto
            halves = _split_extraction_chunk(chunk) if is_timeout_or_context_error(exc) else []
            if halves:
                # Reintento único partiendo el trozo en dos (timeout / fin de contexto).
                splits += 1
                warnings.append(
                    f"Trozo {idx}/{total} falló ({type(exc).__name__}: {exc}); se reintenta partido en 2"
                )
                sub_ok = 0
                for half in halves:
                    _check_stop(should_stop)
                    half_payload = dict(half)
                    half_payload["chunk_index"] = idx
                    half_payload["chunk_total"] = total
                    try:
                        _accept(_call_chunk(half_payload))
                        sub_ok += 1
                    except Exception as exc2:  # noqa: BLE001
                        warnings.append(
                            f"Trozo {idx}/{half.get('split', '?')} falló: {type(exc2).__name__}: {exc2}"
                        )
                        logger.warning("extractor %s trozo %d/%s falló: %s", campaign_id, idx,
                                       half.get("split", "?"), exc2)
                if sub_ok:
                    ok_chunks += 1
                else:
                    failed += 1
            else:
                failed += 1
                warnings.append(f"Trozo {idx}/{total} falló: {type(exc).__name__}: {exc}")
                logger.warning("extractor %s trozo %d/%d falló: %s", campaign_id, idx, total, exc)
        _emit(progress_cb, "extrayendo", idx, total, 10 + int(45 * idx / max(1, total)))
    coverage = dict(ev.get("coverage") or {})
    coverage.update({
        "chunks_total": total, "chunks_ok": ok_chunks, "chunks_failed": failed, "splits": splits,
        "truncated_chunks": any(c.get("kind") == "truncated" for c in chunks),
    })
    if not parts:
        reason = "El agente extractor no pudo analizar ningún trozo: " + (
            warnings[-1] if warnings else "sin detalle"
        )
        logger.warning("extractor %s: %s", campaign_id, reason)
        save_error_artifact(
            session, campaign_id, "extractor_indicadores", reason,
            warnings=warnings + list(ev.get("warnings") or []),
            coverage=coverage, limitations=list(ev.get("limitations") or []),
        )
        if allow_failure:
            return latest_artifact(session, campaign_id, "extractor_indicadores")
        raise registry._ai_error(reason)
    merged = merge_extractions(parts)
    payload = {
        "status": "ok",
        "indicators": merged["indicators"],
        "behaviors": merged["behaviors"],
        "evidence": merged["evidence"],
        "limitations": merged["limitations"] + list(ev.get("limitations") or []),
        "coverage": coverage,
        "warnings": warnings + list(ev.get("warnings") or []),
        "repair_attempts": repair_attempts,
        "provider": provider, "model": model,
    }
    return save_artifact(session, campaign_id, "extractor_indicadores", payload, provider=provider, model=model)


# --------------------------------------------------------------------------- agente OSINT


def _osint_candidates(extraction: dict[str, Any], evidence: dict[str, Any]) -> list[dict[str, Any]]:
    indicators = extraction.get("indicators") or []
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for ind in sorted(
        indicators,
        key=lambda x: (-int(bool(x.get("suggested_ioc"))), -float(x.get("confidence") or 0),
                       -int(x.get("count") or 0), str(x.get("type")), str(x.get("value"))),
    ):
        key = (str(ind.get("type")), str(ind.get("value", "")).lower())
        if not key[1] or key in seen:
            continue
        if key[0] not in ("ip", "asn", "domain", "path", "user_agent", "other"):
            continue
        seen.add(key)
        out.append({
            "type": key[0], "value": key[1], "role": ind.get("role") or "unknown",
            "count": ind.get("count", 0), "confidence": ind.get("confidence", 0),
            "suggested_ioc": bool(ind.get("suggested_ioc")),
        })
        if len(out) >= OSINT_MAX_INDICATORS:
            break
    if out:
        return out
    # Sin indicadores del extractor: derivar candidatos de la evidencia de la campaña
    # para que OSINT funcione aunque la extracción haya fallado o vuelto vacía.
    def _push(kind: str, value: Any, role: str, count: Any) -> None:
        text = str(value or "").strip()
        key = (kind, text.lower())
        if not text or key in seen or len(out) >= OSINT_MAX_INDICATORS:
            return
        seen.add(key)
        try:
            n = int(count or 0)
        except (TypeError, ValueError):
            n = 0
        out.append({"type": kind, "value": text[:500], "role": role, "count": n,
                    "confidence": 0.6, "suggested_ioc": False})

    for item in (evidence.get("ips") or [])[:OSINT_MAX_INDICATORS]:
        if isinstance(item, dict):
            _push("ip", item.get("ip") or item.get("client_ip") or "", "top_ip", item.get("count"))
    for item in (evidence.get("paths_detail") or [])[:8]:
        if isinstance(item, dict):
            _push("path", item.get("path") or "", "top_path", item.get("count"))
    for item in (evidence.get("user_agents_detail") or [])[:5]:
        if isinstance(item, dict):
            _push("user_agent", item.get("user_agent") or "", "top_user_agent", item.get("count"))
    for item in (evidence.get("asns") or [])[:5]:
        if isinstance(item, dict):
            _push("asn", item.get("asn") or "", "top_asn", item.get("events") or item.get("ips"))
    return out


def run_osint(
    campaign_id: str,
    *,
    session: Any,
    ch: Any,
    config: dict[str, Any] | None = None,
    evidence: dict[str, Any] | None = None,
    extraction_artifact: Any | None = None,
    allow_unavailable: bool = True,
    progress_cb: Callable[..., Any] | None = None,
    should_stop: Callable[[], bool] | None = None,
) -> Any:
    """Ejecuta el agente OSINT con web_search (solo perfil Unsloth habilitado)."""
    from ai import router as ai_router

    ev = evidence if evidence is not None else _get_evidence(campaign_id, session, ch)
    art = extraction_artifact if extraction_artifact is not None else latest_artifact(session, campaign_id, "extractor_indicadores")
    extraction = artifact_payload(art)

    def _skip_artifact(reason: str) -> Any:
        # «Sin candidatos» nunca rompe el job (ni desde el botón): se guarda el
        # artefacto skipped con el motivo y la UI lo muestra en la tarjeta OSINT.
        payload = {"status": "skipped", "reason": reason,
                   "queries": [], "findings": [], "known_campaigns": [], "summary": "",
                   "limitations": ["No hay indicadores que buscar."], "provider": "", "model": ""}
        return save_artifact(session, campaign_id, "osint_web", payload)

    # Si el extractor ya falló en el pipeline no se reintenta: OSINT queda skipped con el motivo real.
    if extraction.get("status") == "error":
        return _skip_artifact(f"Extracción falló: {extraction.get('reason') or 'sin detalle'}")
    if not extraction.get("indicators") and art is None:
        # Sin artefacto previo (p. ej. botón OSINT suelto): extraer primero
        try:
            art = run_extractor(campaign_id, session=session, ch=ch, config=config,
                                evidence=ev, progress_cb=progress_cb, should_stop=should_stop,
                                allow_failure=True)
            extraction = artifact_payload(art)
        except Exception as exc:  # noqa: BLE001
            logger.warning("osint %s: sin extracción previa: %s", campaign_id, exc)
            return _skip_artifact(f"Extracción falló: {type(exc).__name__}: {exc}")
        if extraction.get("status") == "error":
            return _skip_artifact(f"Extracción falló: {extraction.get('reason') or 'sin detalle'}")
    candidates = _osint_candidates(extraction, ev)
    if not candidates:
        return _skip_artifact("Sin indicadores candidatos extraídos de los logs.")
    if not _chain_supports_web_search(session, "osint_campania"):
        payload = {
            "status": "unavailable",
            "reason": "Ningún perfil de la cadena de OSINT tiene «Búsqueda web» activa (Admin → IA / APIs).",
            "queries": [], "findings": [], "known_campaigns": [], "summary": "",
            "limitations": ["Búsqueda web no disponible: activa un perfil local Unsloth con web_search."],
            "provider": "", "model": "",
        }
        if not allow_unavailable:
            raise registry._ai_error(payload["reason"])
        return save_artifact(session, campaign_id, "osint_web", payload)

    _emit(progress_cb, "buscando en internet", 0, 1, 58)
    system = ai_router.OSINT_SYSTEM_PROMPT
    budget = _task_input_budget(session, "osint_campania", system, 1500)
    payload_in = {
        "campaign": {"campaign_id": campaign_id, "zone": ev.get("zone"),
                     "window": ev.get("window"), "rules": ev.get("rules")},
        "indicators": candidates,
        "local_ioc_matches": ev.get("ioc_matches") or [],
        "campaign_history": (ev.get("campaign_history") or [])[:30],
        "instructions": "Busca los indicadores más relevantes en internet con web_search; "
                        "máximo 6 búsquedas; no incluyas nombres de tenant ni datos internos.",
    }
    user_text = json.dumps(payload_in, ensure_ascii=False)
    # Presupuesto: si no cabe, recortar indicadores
    while chunker.estimate_tokens(user_text) > budget and len(payload_in["indicators"]) > 3:
        payload_in["indicators"] = payload_in["indicators"][: max(3, len(payload_in["indicators"]) // 2)]
        payload_in["campaign_history"] = payload_in["campaign_history"][: max(3, len(payload_in["campaign_history"]) // 2)]
        user_text = json.dumps(payload_in, ensure_ascii=False)
    if chunker.estimate_tokens(user_text) > budget:
        payload_in = {"campaign": payload_in["campaign"], "indicators": payload_in["indicators"][:5],
                      "instructions": payload_in["instructions"]}
        user_text = json.dumps(payload_in, ensure_ascii=False)
    while len(payload_in["indicators"]) > 1 and chunker.estimate_tokens(user_text) > budget:
        payload_in["indicators"] = payload_in["indicators"][:-1]
        user_text = json.dumps(payload_in, ensure_ascii=False)
    if chunker.estimate_tokens(user_text) > budget:
        raise registry._ai_error("La petición OSINT no cabe en la ventana del modelo de búsqueda web.")
    try:
        res = _run_json_task(
            "osint_campania", system, user_text, OsintReport, session=session, config=config,
            server_tools=["web_search"], require_tools=True, max_tokens_cap=1500, should_stop=should_stop,
        )
        validated: OsintReport = res["validated"]  # type: ignore[assignment]
        payload = {
            "status": validated.status or "ok",
            "queries": validated.queries,
            "findings": [f.model_dump() for f in validated.findings],
            "known_campaigns": [c.model_dump() for c in validated.known_campaigns],
            "summary": validated.summary,
            "limitations": validated.limitations,
            "provider": str(res.get("provider") or ""), "model": str(res.get("model") or ""),
            "tools_used": bool(res.get("tools_used", True)),
            "repair_attempts": int(res.get("repair_attempts", 0) or 0),
        }
        _emit(progress_cb, "buscando en internet", 1, 1, 68)
        return save_artifact(session, campaign_id, "osint_web", payload,
                             provider=payload["provider"], model=payload["model"])
    except Exception as exc:  # noqa: BLE001 - OSINT nunca tumba el informe
        logger.warning("osint %s falló: %s", campaign_id, exc)
        payload = {
            "status": "error", "reason": f"{type(exc).__name__}: {exc}",
            "queries": [], "findings": [], "known_campaigns": [], "summary": "",
            "limitations": ["La búsqueda web falló; el informe se basa solo en logs y correlación local."],
            "provider": "", "model": "",
        }
        if not allow_unavailable:
            raise registry._ai_error(f"OSINT falló: {exc}") from exc
        return save_artifact(session, campaign_id, "osint_web", payload)


# --------------------------------------------------------------------------- agente analista


def _compact_analyst_payload(
    evidence: dict[str, Any],
    extraction: dict[str, Any],
    osint: dict[str, Any] | None,
    caps: dict[str, int] | None = None,
) -> dict[str, Any]:
    caps = caps or {}
    ips_cap = int(caps.get("ips", 80))
    paths_cap = int(caps.get("paths", 50))
    uas_cap = int(caps.get("uas", 50))
    timeline_cap = int(caps.get("timeline", 120))
    hist_cap = int(caps.get("history", 80))
    ind_cap = int(caps.get("indicators", 150))
    ev_cap = int(caps.get("evidence", 100))
    return {
        "task": "informe_final_de_campana (eres el analista final, NO el extractor; devuelve UN objeto CampaignAnalysis)",
        "campaign_id": evidence.get("campaign_id"),
        "zone": evidence.get("zone"),
        "tenant": evidence.get("tenant"),
        "window": evidence.get("window"),
        "rules": evidence.get("rules"),
        "events": evidence.get("events_total", evidence.get("events")),
        "unique_ips": evidence.get("unique_ips"),
        "ips_type": evidence.get("ips_type"),
        "ips": (evidence.get("ips") or [])[:ips_cap],
        "top_asns": (evidence.get("asns") or evidence.get("top_asns") or [])[:20],
        "paths": (evidence.get("paths_detail") or [])[:paths_cap],
        "user_agents": (evidence.get("user_agents_detail") or [])[:uas_cap],
        "methods": evidence.get("methods"),
        "waf_actions": evidence.get("waf_actions"),
        "geo": evidence.get("geo"),
        "ioc_matches": evidence.get("ioc_matches"),
        "related_events_same_tenant_other_zones": evidence.get("related_events_same_tenant_other_zones"),
        "timeline": (evidence.get("timeline") or [])[:timeline_cap],
        "campaign_history": (evidence.get("campaign_history") or [])[:hist_cap],
        "coverage": evidence.get("coverage") or {},
        "limitations": evidence.get("limitations") or [],
        "evidence_warnings": evidence.get("warnings") or [],
        "extracted_indicators": {
            "indicators": (extraction.get("indicators") or [])[:ind_cap],
            "behaviors": (extraction.get("behaviors") or [])[:60],
            "evidence": (extraction.get("evidence") or [])[:ev_cap],
            "limitations": (extraction.get("limitations") or [])[:30],
            "coverage": extraction.get("coverage") or {},
        } if extraction else None,
        "osint": (
            {
                "status": osint.get("status"), "reason": osint.get("reason"),
                "queries": (osint.get("queries") or [])[:10],
                "findings": (osint.get("findings") or [])[:40],
                "known_campaigns": (osint.get("known_campaigns") or [])[:20],
                "summary": osint.get("summary") or "",
                "limitations": (osint.get("limitations") or [])[:20],
            } if osint is not None else None
        ),
    }


def _fit_payload(payload: dict[str, Any], budget: int, build: Callable[[dict[str, int]], dict[str, Any]]) -> str:
    """Reduce listas de forma determinista hasta que el JSON quepa en `budget`."""
    caps = [{"ips": 80, "paths": 50, "uas": 50, "timeline": 120, "history": 80, "indicators": 150, "evidence": 100},
            {"ips": 40, "paths": 25, "uas": 25, "timeline": 60, "history": 40, "indicators": 80, "evidence": 50},
            {"ips": 20, "paths": 12, "uas": 12, "timeline": 30, "history": 20, "indicators": 40, "evidence": 25},
            {"ips": 10, "paths": 8, "uas": 8, "timeline": 12, "history": 10, "indicators": 20, "evidence": 12},
            {"ips": 5, "paths": 5, "uas": 5, "timeline": 5, "history": 5, "indicators": 10, "evidence": 5}]
    last_text = json.dumps(payload, ensure_ascii=False)
    for cap in caps:
        candidate = payload if cap == caps[0] else build(cap)
        text = json.dumps(candidate, ensure_ascii=False)
        last_text = text
        if chunker.estimate_tokens(text) <= budget:
            return text
    # Último recurso: núcleo mínimo
    minimal = build({"ips": 2, "paths": 2, "uas": 2, "timeline": 2, "history": 2, "indicators": 5, "evidence": 2})
    minimal["extracted_indicators"] = {"indicators": (minimal.get("extracted_indicators") or {}).get("indicators", [])[:5]}
    minimal["osint"] = None
    text = json.dumps(minimal, ensure_ascii=False)
    if chunker.estimate_tokens(text) > budget:
        raise registry._ai_error("El contexto de la campaña no cabe en la ventana del modelo ni compactado.")
    return text


def _fallback_analysis_payload(
    evidence: dict[str, Any],
    extraction: dict[str, Any],
    osint: dict[str, Any] | None,
    reason: str,
) -> dict[str, Any]:
    """Construye un CampaignAnalysis de respaldo (determinista) con la evidencia disponible."""
    from ai.schemas import SEVERITIES

    indicators_raw = extraction.get("indicators") or []
    indicators: list[dict[str, Any]] = []
    ioc_candidates: list[dict[str, Any]] = []
    for ind in indicators_raw[:150]:
        if not isinstance(ind, dict) or not ind.get("value"):
            continue
        item = {
            "type": ind.get("type", "other"), "value": ind.get("value", ""),
            "role": ind.get("role", "unknown"), "count": ind.get("count", 0),
            "first_seen": ind.get("first_seen", ""), "last_seen": ind.get("last_seen", ""),
            "confidence": ind.get("confidence", 0.0), "source": ind.get("source", "logs"),
            "tags": ind.get("tags") or [], "suggested_ioc": bool(ind.get("suggested_ioc")),
            "notes": ind.get("notes", ""),
        }
        indicators.append(item)
        if len(ioc_candidates) < 50 and (
            item["suggested_ioc"] or (str(item["type"]) in ("ip", "path", "user_agent", "domain") and float(item["confidence"] or 0) >= 0.5)
        ):
            ioc_candidates.append({
                "type": item["type"], "value": item["value"],
                "confidence": item["confidence"],
                "reason": item["role"] if item["role"] not in ("", "unknown") else "extraído de los logs",
            })
    behaviors = [str(b) for b in (extraction.get("behaviors") or []) if b][:40]
    observed: list[dict[str, Any]] = []
    for ev in (extraction.get("evidence") or [])[:60]:
        if isinstance(ev, dict):
            observed.append({
                "claim": ev.get("claim", ""), "evidence": ev.get("evidence", ""),
                "confidence": ev.get("confidence", 0.5), "source": ev.get("source", "logs"),
            })
    if not observed:
        for b in behaviors[:20]:
            observed.append({"claim": "Comportamiento observado", "evidence": b,
                             "confidence": 0.5, "source": "logs"})
    paths = [p for p in (evidence.get("paths_detail") or []) if isinstance(p, dict)][:8]
    uas = [u for u in (evidence.get("user_agents_detail") or []) if isinstance(u, dict)][:5]
    asns = [a for a in (evidence.get("asns") or []) if isinstance(a, dict)][:5]
    osint = osint or {}
    osint_findings = [f for f in (osint.get("findings") or []) if isinstance(f, dict)][:40]
    known_campaigns = [c for c in (osint.get("known_campaigns") or []) if isinstance(c, dict)][:20]

    campaign_id = evidence.get("campaign_id", "")
    zone = evidence.get("zone", "")
    events = evidence.get("events_total", evidence.get("events", 0)) or 0
    unique_ips = evidence.get("unique_ips", 0) or 0
    # v0.0.0.22: distinguir «no ejecutada» de «falló» y «devolvió 0» para que el
    # respaldo diga la verdad sobre la extracción (antes siempre «0 indicadores»).
    if indicators:
        extraction_note = f"{len(indicators)} indicadores extraídos de los logs"
    elif extraction.get("status") == "error":
        extraction_note = "sin extracción de indicadores (el extractor falló)"
    elif not extraction:
        extraction_note = "sin extracción de indicadores (no se ha ejecutado)"
    else:
        extraction_note = "sin indicadores estructurados del extractor"
    summary = (
        f"Informe automático de respaldo de {zone or campaign_id}: {events} eventos, "
        f"{unique_ips} IPs en eventos firewall y {extraction_note}."
    )
    lines = [
        "## Resumen",
        summary,
        "",
        "> **Aviso:** el agente analista IA no devolvió un JSON válido; este informe se ha generado "
        f"automáticamente con la evidencia de logs, extracción y OSINT. Motivo: `{str(reason)[:300]}`",
        "",
        "## Indicadores observados",
    ]
    if indicators[:25]:
        for ind in indicators[:25]:
            lines.append(f"- **{ind['type']}** `{ind['value']}` — rol {ind['role']}, {ind['count']} eventos, "
                         f"confianza {int(round(float(ind['confidence'] or 0) * 100))}%")
    else:
        lines.append("- Sin indicadores estructurados; revisa el contexto y los paths/user-agents.")
    if behaviors:
        lines += ["", "## Comportamiento observado"]
        lines += [f"- {b}" for b in behaviors[:15]]
    if paths:
        lines += ["", "## Paths más solicitados"]
        lines += [f"- `{p.get('path', '')}` ({p.get('count', 0)} eventos)" for p in paths]
    if uas:
        lines += ["", "## User-Agents observados"]
        lines += [f"- `{u.get('user_agent', '')}` ({u.get('count', 0)} eventos)" for u in uas]
    if asns:
        lines += ["", "## ASNs"]
        lines += [f"- {a.get('asn', '')} {a.get('name', '')} ({a.get('events', 0)} eventos)" for a in asns]
    known = known_campaigns or [f for f in osint_findings if f.get("known_campaign")]
    if known:
        lines += ["", "## Campañas conocidas (OSINT)"]
        for kc in known[:10]:
            name = kc.get("name") or kc.get("known_campaign") or "campaña"
            lines.append(f"- {name}")
    if not known and osint.get("status") and osint.get("status") not in ("ok",):
        lines += ["", f"OSINT: `{osint.get('status')}` {osint.get('reason') or ''}".strip()]

    limitations: list[str] = []
    extraction_limitation = ""
    if extraction.get("status") == "error":
        extraction_limitation = ("La extracción de indicadores falló: "
                                 f"{str(extraction.get('reason') or 'sin detalle')[:300]}")
    elif not extraction:
        extraction_limitation = ("No se ha ejecutado la extracción de indicadores; este informe se basa "
                                 "en los agregados de ClickHouse. Ejecuta «Extraer indicadores» o "
                                 "«Analizar con IA» para incluir los indicadores en el informe.")
    elif not indicators:
        extraction_limitation = "El extractor no devolvió indicadores estructurados."
    sources_lim: list[Any] = [extraction.get("limitations") or [], evidence.get("limitations") or [],
                              [f"Informe automático de respaldo: {reason}"[:500]]]
    if extraction_limitation:
        sources_lim.append([extraction_limitation])
    for src in sources_lim:
        for item in src:
            text = str(item).strip()
            if text and text not in limitations:
                limitations.append(text[:1000])
    severity = str(evidence.get("severity") or "").lower()
    if severity not in SEVERITIES:
        severity = "media"
    actions = [
        "Revisar los indicadores y user-agents extraídos de los logs.",
        "Validar los paths solicitados y aplicar bloqueo/WAF si procede.",
        "Repetir el análisis con IA cuando el modelo analista vuelva a estar disponible.",
    ]
    hunting: list[str] = []
    if paths:
        hunting.append(f"Buscar más peticiones a `{paths[0].get('path', '')}` en los últimos 7 días.")
    if uas:
        hunting.append("Cruzar el User-Agent observado con otras campañas del tenant.")
    payload = {
        "verdict": "unknown",
        "confidence": 0.0,
        "campaign_type": "informe_automatico",
        "framework_similarity": {"matches": [], "evidence": ""},
        "mitre_attack": [],
        "severity": severity,
        "narrative": "\n".join(lines),
        "recommended_actions": actions,
        "false_positive_risk": "medio",
        "summary": summary,
        "indicators": indicators,
        "observed_evidence": observed,
        "known_campaigns": known_campaigns,
        "osint_findings": osint_findings,
        "mitre_details": [],
        "limitations": limitations[:60],
        "ioc_candidates": ioc_candidates,
        "hunting_ideas": hunting,
        "osint_status": str(osint.get("status") or "skipped"),
        "coverage": {**(evidence.get("coverage") or {}), "fallback": True},
        "analysis_fallback": True,
        "fallback_reason": str(reason)[:1000],
    }
    return payload


ANALYST_SKELETON: dict[str, Any] = {
    "verdict": "unknown",
    "confidence": 0.0,
    "campaign_type": "reconocimiento",
    "severity": "media",
    "false_positive_risk": "medio",
    "summary": "Una frase de resumen en español.",
    "narrative": "## Resumen\nTexto en Markdown con lo que consta en la evidencia.",
    "indicators": [],
    "observed_evidence": [],
    "mitre_attack": [],
    "mitre_details": [],
    "framework_similarity": {"matches": [], "evidence": ""},
    "ioc_candidates": [],
    "hunting_ideas": [],
    "recommended_actions": [],
    "limitations": [],
    "known_campaigns": [],
    "osint_findings": [],
    "osint_status": "skipped",
    "coverage": {},
}


def _strict_analyst_payload(ev: dict[str, Any], extraction: dict[str, Any]) -> dict[str, Any]:
    """Payload mínimo para el intento estricto del analista (v0.0.0.22).

    Sin listas largas de IPs/paths/UAs (los modelos pequeños las copiaban como
    respuesta) y con la plantilla literal del objeto dentro del mensaje del
    usuario: el modelo solo tiene que copiarla y rellenarla.
    """
    return {
        "task": "informe_final_de_campana (copia plantilla_respuesta y rellénala; NO eres el extractor)",
        "campaign_id": ev.get("campaign_id"),
        "zone": ev.get("zone"),
        "tenant": ev.get("tenant"),
        "window": ev.get("window"),
        "rules": ev.get("rules"),
        "events": ev.get("events_total", ev.get("events")),
        "unique_ips": ev.get("unique_ips"),
        "ips_type": ev.get("ips_type"),
        "top_asns": (ev.get("asns") or ev.get("top_asns") or [])[:3],
        "paths_top": [p.get("path") for p in (ev.get("paths_detail") or [])[:5] if isinstance(p, dict)],
        "user_agents_top": [u.get("user_agent") for u in (ev.get("user_agents_detail") or [])[:3] if isinstance(u, dict)],
        "indicadores_extraidos": (extraction.get("indicators") or [])[:10],
        "coverage": ev.get("coverage") or {},
        "limitations": ev.get("limitations") or [],
        "instrucciones": (
            "Rellena y devuelve EXCLUSIVAMENTE el objeto de plantilla_respuesta como ÚNICO JSON. "
            "No devuelvas una lista ni un indicador suelto; los indicadores van dentro de la clave "
            "indicators del objeto."
        ),
        "plantilla_respuesta": dict(ANALYST_SKELETON),
    }


def run_analyst(
    campaign_id: str,
    *,
    session: Any,
    ch: Any,
    config: dict[str, Any] | None = None,
    evidence: dict[str, Any] | None = None,
    extraction_artifact: Any | None = None,
    osint_artifact: Any | None = None,
    progress_cb: Callable[..., Any] | None = None,
    should_stop: Callable[[], bool] | None = None,
) -> Any:
    """Ejecuta el agente analista/generador de informe y guarda `AiAnalysis`."""
    from ai import router as ai_router
    from app.models import AiAnalysis, Campaign

    ev = evidence if evidence is not None else _get_evidence(campaign_id, session, ch)
    campaign = session.get(Campaign, campaign_id)
    if campaign is None:
        raise registry._ai_error(f"Campaña no encontrada: {campaign_id}")
    extraction = artifact_payload(extraction_artifact) if extraction_artifact is not None else {}
    osint = artifact_payload(osint_artifact) if osint_artifact is not None else None
    system = ai_router.SYSTEM_PROMPT
    budget = _task_input_budget(session, "analisis_profundo", system, 2000)
    base_payload = _compact_analyst_payload(ev, extraction, osint)
    user_text = _fit_payload(base_payload, budget, lambda caps: _compact_analyst_payload(ev, extraction, osint, caps))
    _emit(progress_cb, "sintetizando", 1, 1, 74)
    validated: CampaignAnalysis | None = None
    res: dict[str, Any] | None = None
    fallback_reason = ""
    try:
        res = _run_json_task(
            "analisis_profundo", system, user_text, CampaignAnalysis, session=session,
            config=config, max_tokens_cap=2000, should_stop=should_stop,
        )
        validated = res["validated"]
        if not isinstance(validated, CampaignAnalysis):
            raise registry._ai_error("La tarea de análisis no ha devuelto un CampaignAnalysis")
    except Exception as exc:  # noqa: BLE001 - reintento compacto y respaldo determinista
        first_reason = f"{type(exc).__name__}: {exc}"
        logger.warning("analista %s falló (%s); reintento con contexto compacto", campaign_id, first_reason)
        _emit(progress_cb, "reintento analista", 1, 1, 80)
        try:
            compact_caps = {"ips": 10, "paths": 8, "uas": 8, "timeline": 10,
                            "history": 8, "indicators": 15, "evidence": 10}
            compact = _compact_analyst_payload(ev, extraction, osint, compact_caps)
            compact_text = json.dumps(compact, ensure_ascii=False)
            if chunker.estimate_tokens(compact_text) > budget:
                compact_text = _fit_payload(
                    compact, budget,
                    lambda caps: _compact_analyst_payload(ev, extraction, osint, caps),
                )
            res = _run_json_task(
                "analisis_profundo", system, compact_text, CampaignAnalysis, session=session,
                config=config, max_tokens_cap=2000, should_stop=should_stop,
            )
            validated = res["validated"]
            if not isinstance(validated, CampaignAnalysis):
                raise registry._ai_error("La tarea de análisis no ha devuelto un CampaignAnalysis")
        except Exception as exc2:  # noqa: BLE001
            # Tercer intento (v0.0.0.22): payload mínimo sin listas + plantilla literal
            # del objeto y system con modo estricto. Los modelos pequeños copiaban
            # las listas del payload (indicadores) en vez de redactar el informe.
            logger.warning("analista %s: reintento compacto falló (%s); intento estricto con plantilla", campaign_id, exc2)
            _emit(progress_cb, "intento estricto", 1, 1, 84)
            try:
                strict_system = system + ai_router.STRICT_ANALYST_SUFFIX
                strict_text = json.dumps(_strict_analyst_payload(ev, extraction), ensure_ascii=False)
                strict_budget = _task_input_budget(session, "analisis_profundo", strict_system, 2000)
                if chunker.estimate_tokens(strict_text) > strict_budget:
                    strict_text = json.dumps(
                        {k: v for k, v in _strict_analyst_payload(ev, extraction).items()
                         if k not in ("paths_top", "user_agents_top", "top_asns")},
                        ensure_ascii=False,
                    )
                res = _run_json_task(
                    "analisis_profundo", strict_system, strict_text, CampaignAnalysis, session=session,
                    config=config, max_tokens_cap=2000, should_stop=should_stop,
                )
                validated = res["validated"]
                if not isinstance(validated, CampaignAnalysis):
                    raise registry._ai_error("La tarea de análisis no ha devuelto un CampaignAnalysis")
            except Exception as exc3:  # noqa: BLE001
                # El analista nunca deja el job sin informe: si el modelo no cumple el
                # contrato JSON de CampaignAnalysis, se guarda el informe determinista
                # construido con la evidencia de la campaña (haya o no extracción/OSINT).
                fallback_reason = f"{type(exc3).__name__}: {exc3}"
                logger.warning("analista %s: informe de respaldo automático (%s)", campaign_id, fallback_reason)
                _emit(progress_cb, "informe de respaldo", 1, 1, 88)
                fallback_data = _fallback_analysis_payload(ev, extraction, osint, fallback_reason)
                validated = CampaignAnalysis.model_validate(fallback_data)
                res = {"provider": "fallback", "model": "evidencia+agentes", "repair_attempts": 0}
    payload = validated.model_dump()
    payload["repair_attempts"] = int((res or {}).get("repair_attempts", 0) or 0)
    if getattr(validated, "analysis_fallback", False):
        payload["analysis_fallback"] = True
        payload["fallback_reason"] = fallback_reason or getattr(validated, "fallback_reason", "")
    # Añadir cobertura/OSINT de forma determinista si el modelo no lo hizo
    if not payload.get("coverage"):
        payload["coverage"] = ev.get("coverage") or {}
    if not payload.get("osint_status"):
        payload["osint_status"] = str((osint or {}).get("status") or ("skipped" if osint is None else ""))
    if extraction.get("limitations"):
        existing_lim = list(payload.get("limitations") or [])
        for lim in extraction["limitations"]:
            if lim not in existing_lim:
                existing_lim.append(lim)
        payload["limitations"] = existing_lim[:60]
    if not payload.get("indicators") and extraction.get("indicators"):
        # Fallback: si el analista no repitió indicadores, conservar los del extractor
        payload["indicators"] = [
            {k: ind.get(k) for k in ("type", "value", "role", "count", "confidence", "source", "tags", "suggested_ioc", "notes")}
            for ind in extraction["indicators"][:150]
        ]
    analysis = AiAnalysis(
        campaign_id=campaign_id,
        provider=str(res["provider"]),
        model=str(res["model"]),
        verdict=validated.verdict,
        confidence=float(validated.confidence),
        payload=json.dumps(payload, ensure_ascii=False),
        created_at=utcnow(),
    )
    session.add(analysis)
    if campaign.status == "new":
        campaign.status = "analyzed"
        session.add(campaign)
    session.commit()
    session.refresh(analysis)
    return analysis


# --------------------------------------------------------------------------- pipeline y chat


def analyze_campaign(
    campaign_id: str,
    *,
    session: Any,
    ch: Any,
    config: dict[str, Any] | None = None,
    use_osint: bool = True,
    progress_cb: Callable[..., Any] | None = None,
    should_stop: Callable[[], bool] | None = None,
) -> Any:
    """Pipeline: evidencia → extractor (troceado) → OSINT → analista."""
    from app.models import Campaign

    campaign = session.get(Campaign, campaign_id)
    if campaign is None:
        raise registry._ai_error(f"Campaña no encontrada: {campaign_id}")
    _emit(progress_cb, "evidencia", 0, 1, 5)
    ev = _get_evidence(campaign_id, session, ch)
    _emit(progress_cb, "evidencia", 1, 1, 10)

    extraction_art = None
    try:
        extraction_art = run_extractor(
            campaign_id, session=session, ch=ch, config=config, evidence=ev,
            progress_cb=progress_cb, should_stop=should_stop, allow_failure=True,
        )
        if extraction_art is not None and artifact_payload(extraction_art).get("status") == "error":
            _emit(progress_cb, "extractor con error", 0, 1, 50)
    except Exception as exc:  # noqa: BLE001 - el informe puede seguir con la evidencia base
        logger.warning("pipeline %s: extractor falló: %s", campaign_id, exc)
        _emit(progress_cb, "extractor con error", 0, 1, 50)
        try:
            extraction_art = save_error_artifact(
                session, campaign_id, "extractor_indicadores", f"{type(exc).__name__}: {exc}",
                coverage=ev.get("coverage") or {}, limitations=ev.get("limitations") or [],
            )
        except Exception:  # noqa: BLE001
            extraction_art = None

    osint_art = None
    if use_osint:
        try:
            osint_art = run_osint(
                campaign_id, session=session, ch=ch, config=config, evidence=ev,
                extraction_artifact=extraction_art, allow_unavailable=True,
                progress_cb=progress_cb, should_stop=should_stop,
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("pipeline %s: OSINT falló: %s", campaign_id, exc)

    analysis = run_analyst(
        campaign_id, session=session, ch=ch, config=config, evidence=ev,
        extraction_artifact=extraction_art, osint_artifact=osint_art,
        progress_cb=progress_cb, should_stop=should_stop,
    )
    return analysis


# --------------------------------------------------------------------------- agente informe a medida


def clean_custom_instructions(instructions: Any) -> str:
    """Valida y normaliza las instrucciones del informe a medida."""
    text = str(instructions or "").strip()
    if not text:
        raise AgentError("Escribe las instrucciones para el informe a medida.")
    if len(text) > MAX_CUSTOM_INSTRUCTIONS:
        raise AgentError(
            f"Las instrucciones son demasiado largas (máximo {MAX_CUSTOM_INSTRUCTIONS} caracteres)."
        )
    return text


def run_custom_report(
    campaign_id: str,
    instructions: str,
    *,
    session: Any,
    ch: Any,
    config: dict[str, Any] | None = None,
    progress_cb: Callable[..., Any] | None = None,
    should_stop: Callable[[], bool] | None = None,
) -> Any:
    """Genera un informe Markdown a medida con las instrucciones del analista (v0.0.0.21).

    Reutiliza el payload compacto del analista (evidencia + extracción + OSINT)
    y la tarea de texto libre `informe_a_medida` (sin contrato JSON: el entregable
    es Markdown). El informe queda en un artefacto `informe_personalizado`.
    """
    from ai import router as ai_router

    instructions = clean_custom_instructions(instructions)
    ev = _get_evidence(campaign_id, session, ch)
    extraction_art = latest_artifact(session, campaign_id, "extractor_indicadores")
    extraction = artifact_payload(extraction_art) if extraction_art is not None else {}
    osint_art = latest_artifact(session, campaign_id, "osint_web")
    osint = artifact_payload(osint_art) if osint_art is not None else None
    system = ai_router.CUSTOM_REPORT_SYSTEM_PROMPT
    budget = _task_input_budget(session, "informe_a_medida", system, 2000)

    def build(caps: dict[str, int] | None = None) -> dict[str, Any]:
        payload = _compact_analyst_payload(ev, extraction, osint, caps)
        payload["task"] = "informe_a_medida (sigue las INSTRUCCIONES; entrega SOLO Markdown, no JSON)"
        payload["instrucciones"] = instructions
        return payload

    user_text = _fit_payload(build(), budget, build)
    _emit(progress_cb, "redactando informe a medida", 0, 1, 40)
    res = ai_router.run_text_task(
        "informe_a_medida", system, user_text,
        parts=[user_text], part_header="EVIDENCIA DE LA CAMPAÑA (parte {i}/{n}):",
        progress_cb=progress_cb, should_stop=should_stop,
    )
    report_md = str(res.get("text") or "").strip()
    if not report_md:
        raise registry._ai_error("El informe a medida quedó vacío; revisa las instrucciones e inténtalo de nuevo.")
    payload = {
        "status": "ok",
        "instructions": instructions,
        "report_md": report_md,
        "coverage": ev.get("coverage") or {},
        "limitations": list(ev.get("limitations") or []),
        "warnings": ([str(res.get("notice"))] if res.get("notice") else [])
                     + list(ev.get("warnings") or []),
        "provider": str(res.get("provider") or ""), "model": str(res.get("model") or ""),
    }
    _emit(progress_cb, "redactando informe a medida", 1, 1, 95)
    return save_artifact(
        session, campaign_id, "informe_personalizado", payload,
        provider=payload["provider"], model=payload["model"],
    )


def run_single_agent(
    agent_id: str,
    campaign_id: str,
    *,
    session: Any,
    ch: Any,
    config: dict[str, Any] | None = None,
    progress_cb: Callable[..., Any] | None = None,
    should_stop: Callable[[], bool] | None = None,
    instructions: str = "",
) -> dict[str, Any]:
    """Ejecuta un agente individual del catálogo (botones de la campaña)."""
    if agent_id not in AGENTS_BY_ID:
        raise AgentError(f"Agente desconocido: {agent_id}")
    if agent_id == "extractor_indicadores":
        art = run_extractor(campaign_id, session=session, ch=ch, config=config,
                            progress_cb=progress_cb, should_stop=should_stop)
        payload = artifact_payload(art)
        return {"agent_id": agent_id, "artifact_id": art.id, "status": payload.get("status", "ok"),
                "indicators": len(payload.get("indicators") or []),
                "reason": payload.get("reason", ""),
                "provider": art.provider, "model": art.model}
    if agent_id == "osint_web":
        art = run_osint(campaign_id, session=session, ch=ch, config=config,
                        allow_unavailable=False, progress_cb=progress_cb, should_stop=should_stop)
        payload = artifact_payload(art)
        return {"agent_id": agent_id, "artifact_id": art.id, "status": payload.get("status", "ok"),
                "findings": len(payload.get("findings") or []),
                "known_campaigns": len(payload.get("known_campaigns") or []),
                "reason": payload.get("reason", ""),
                "provider": art.provider, "model": art.model}
    if agent_id == "analista_campana":
        # v0.0.0.22: el botón «Generar informe» sintetiza también los artefactos que ya
        # existan (extractor/OSINT), igual que el pipeline «Analizar con IA». Antes
        # se ignoraban y el informe (y su respaldo) decía «0 indicadores extraídos».
        extraction_art = latest_artifact(session, campaign_id, "extractor_indicadores")
        osint_art = latest_artifact(session, campaign_id, "osint_web")
        analysis = run_analyst(campaign_id, session=session, ch=ch, config=config,
                               extraction_artifact=extraction_art, osint_artifact=osint_art,
                               progress_cb=progress_cb, should_stop=should_stop)
        return {"agent_id": agent_id, "analysis_id": analysis.id, "provider": analysis.provider,
                "model": analysis.model, "verdict": analysis.verdict, "confidence": analysis.confidence,
                "created_at": iso_z(analysis.created_at)}
    if agent_id == "informe_personalizado":
        art = run_custom_report(campaign_id, instructions, session=session, ch=ch, config=config,
                                progress_cb=progress_cb, should_stop=should_stop)
        payload = artifact_payload(art)
        return {"agent_id": agent_id, "artifact_id": art.id, "status": payload.get("status", "ok"),
                "chars": len(payload.get("report_md") or ""),
                "provider": art.provider, "model": art.model}
    raise AgentError(f"Agente no ejecutable individualmente: {agent_id}")


# --------------------------------------------------------------------------- chat append-only


def clean_chat_question(question: Any) -> str:
    text = str(question or "").strip()
    if not text:
        raise AgentError("Escribe una pregunta.")
    if len(text) > MAX_CHAT_QUESTION_LENGTH:
        raise AgentError(f"La pregunta es demasiado larga (máximo {MAX_CHAT_QUESTION_LENGTH} caracteres).")
    return text


_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_ASN_RE = re.compile(r"\bAS(\d{1,10})\b", re.I)
_PATH_RE = re.compile(r"(/[A-Za-z0-9._~%!$&'()*+,;=:@/-]{1,180})")
_QUOTE_RE = re.compile(r"[\"'“”‘’]([^\"'“”‘’]{3,160})[\"'“”‘’]")


def retrieve_relevant_logs(
    campaign_id: str,
    question: str,
    *,
    session: Any,
    ch: Any,
    limit: int = MAX_CHAT_LOGS,
) -> list[dict[str, Any]]:
    """Recupera de ClickHouse eventos de la campaña relevantes a la pregunta (acotado)."""
    if ch is None:
        return []
    from app.models import Campaign, Zone
    from detection.correlation import _event_where

    try:
        campaign = session.get(Campaign, campaign_id)
        if campaign is None:
            return []
        zone = session.get(Zone, campaign.zone_id)
        started = campaign.started_at
        ended = campaign.ended_at or campaign.started_at
        selector = None
        if campaign.selector:
            try:
                parsed = json.loads(campaign.selector)
                if isinstance(parsed, dict):
                    selector = parsed
            except (TypeError, ValueError):
                selector = None
        where, params = _event_where(campaign.zone_id, started, ended, selector)
        extra: list[str] = []
        ips = list(dict.fromkeys(_IPV4_RE.findall(question or "")))[:10]
        if ips:
            extra.append("client_ip IN {q_ips:Array(String)}")
            params["q_ips"] = ips
        paths = [p for p in list(dict.fromkeys(_PATH_RE.findall(question or ""))) if len(p) > 1][:3]
        for i, p in enumerate(paths):
            key = f"q_path{i}"
            extra.append(f"positionCaseInsensitive(path, {{{key}:String}}) > 0")
            params[key] = p[:120]
        asns = list(dict.fromkeys(_ASN_RE.findall(question or "")))[:3]
        if asns:
            try:
                extra.append(f"asn IN {{{'q_asns'}:Array(UInt32)}}")
                params["q_asns"] = [int(a) for a in asns]
            except ValueError:
                pass
        quotes = list(dict.fromkeys(_QUOTE_RE.findall(question or "")))[:3]
        low_q = (question or "").lower()
        if quotes and any(k in low_q for k in ("user-agent", "user agent", "ua", "path", "ruta")):
            for i, qtext in enumerate(quotes):
                key = f"q_text{i}"
                extra.append(f"(positionCaseInsensitive(user_agent, {{{key}:String}}) > 0 OR positionCaseInsensitive(path, {{{key}:String}}) > 0)")
                params[key] = qtext[:120]
        sql = (
            "SELECT datetime, client_ip, asn, country, method, path, user_agent, action "
            "FROM siem.events WHERE " + where + ((" AND " + " AND ".join(extra)) if extra else "")
            + f" ORDER BY datetime DESC LIMIT {int(limit)}"
        )
        rows = ch.query(sql, parameters=params).result_rows or []
    except Exception as exc:  # noqa: BLE001 - el chat sigue sin logs crudos
        logger.warning("chat %s: no se pudieron recuperar logs relevantes: %s", campaign_id, exc)
        return []
    out: list[dict[str, Any]] = []
    from app.timeutils import ensure_utc
    for r in rows:
        if not r:
            continue
        dt = r[0]
        try:
            dt_text = iso_z(ensure_utc(dt)) if hasattr(dt, "tzinfo") else str(dt or "")
        except Exception:  # noqa: BLE001
            dt_text = str(dt or "")
        out.append({
            "datetime": dt_text,
            "ip": str(r[1] or "") if len(r) > 1 else "",
            "asn": int(r[2] or 0) if len(r) > 2 and str(r[2] or "").isdigit() else 0,
            "country": str(r[3] or "") if len(r) > 3 else "",
            "method": str(r[4] or "") if len(r) > 4 else "",
            "path": str(r[5] or "")[:300] if len(r) > 5 else "",
            "user_agent": str(r[6] or "")[:300] if len(r) > 6 else "",
            "action": str(r[7] or "") if len(r) > 7 else "",
        })
    return out


def _chat_history(session: Any, campaign_id: str, limit: int = 12) -> list[dict[str, Any]]:
    from app.models import CampaignChatMessage

    rows = list(session.exec(
        select(CampaignChatMessage)
        .where(CampaignChatMessage.campaign_id == campaign_id)
        .order_by(CampaignChatMessage.id.desc())
        .limit(limit)
    ).all())
    rows.reverse()
    out: list[dict[str, Any]] = []
    for row in rows:
        meta = _parse_json(row.sources_json or "{}")
        out.append({
            "role": row.role, "content": row.content,
            "correction_note": meta.get("correction_note", "") if row.role == "assistant" else "",
        })
    return out


def run_campaign_chat_reply(
    campaign_id: str,
    message_id: int,
    *,
    session: Any,
    ch: Any,
    config: dict[str, Any] | None = None,
    use_search: bool = False,
    progress_cb: Callable[..., Any] | None = None,
    should_stop: Callable[[], bool] | None = None,
) -> Any:
    """Genera la respuesta del chat para un mensaje de usuario y la añade al hilo."""
    from ai import router as ai_router
    from app.models import AiAnalysis, Campaign, CampaignChatMessage, Zone

    message = session.get(CampaignChatMessage, int(message_id))
    if message is None or message.campaign_id != campaign_id or message.role != "user":
        raise registry._ai_error("Mensaje de chat no encontrado.")
    campaign = session.get(Campaign, campaign_id)
    if campaign is None:
        raise registry._ai_error(f"Campaña no encontrada: {campaign_id}")
    question = str(message.content or "").strip()

    analysis = session.exec(
        select(AiAnalysis).where(AiAnalysis.campaign_id == campaign_id)
        .order_by(AiAnalysis.created_at.desc(), AiAnalysis.id.desc())
    ).first()
    report_payload: dict[str, Any] = {}
    if analysis is not None:
        report_payload = _parse_json(analysis.payload or "{}")
    extraction = artifact_payload(latest_artifact(session, campaign_id, "extractor_indicadores"))
    osint = artifact_payload(latest_artifact(session, campaign_id, "osint_web"))
    logs = retrieve_relevant_logs(campaign_id, question, session=session, ch=ch)
    _emit(progress_cb, "preparando contexto", 0, 1, 20)

    def build_payload(log_limit: int, hist_limit: int, ind_limit: int, narrative_limit: int) -> dict[str, Any]:
        report = dict(report_payload)
        if report.get("narrative"):
            report["narrative"] = str(report["narrative"])[:narrative_limit]
        if report.get("indicators"):
            report["indicators"] = list(report["indicators"])[:ind_limit]
        zone_row = session.get(Zone, campaign.zone_id)
        return {
            "campaign_id": campaign_id,
            "zone": zone_row.domain if zone_row is not None else campaign.zone_id,
            "pregunta": question,
            "informe_actual": report if report else None,
            "indicadores_extraidos": {
                "indicators": (extraction.get("indicators") or [])[:ind_limit],
                "behaviors": (extraction.get("behaviors") or [])[:40],
            } if extraction else None,
            "osint": {
                "status": osint.get("status"), "findings": (osint.get("findings") or [])[:20],
                "known_campaigns": (osint.get("known_campaigns") or [])[:10],
            } if osint else None,
            "historial": _chat_history(session, campaign_id, limit=hist_limit),
            "logs_relevantes": logs[:log_limit],
            "logs_nota": (
                f"{len(logs[:log_limit])} eventos recuperados de ClickHouse para la campaña "
                "(filtrados por IP/path/ASN/términos de la pregunta)." if logs else
                "No se pudieron recuperar eventos crudos adicionales; usa el informe y los agregados."
            ),
        }

    system = ai_router.CHAT_SYSTEM_PROMPT
    budget = _task_input_budget(session, "chat_campania", system, 1500)
    text = json.dumps(build_payload(MAX_CHAT_LOGS, 12, 80, 6000), ensure_ascii=False)
    for log_limit, hist_limit, ind_limit, narrative_limit in (
        (MAX_CHAT_LOGS, 12, 80, 6000), (30, 8, 50, 4000), (15, 6, 30, 2500),
        (8, 4, 15, 1500), (4, 2, 8, 800),
    ):
        candidate = build_payload(log_limit, hist_limit, ind_limit, narrative_limit)
        text = json.dumps(candidate, ensure_ascii=False)
        if chunker.estimate_tokens(text) <= budget:
            payload_out = candidate
            break
    else:
        payload_out = build_payload(2, 2, 5, 600)
        text = json.dumps(payload_out, ensure_ascii=False)
        if chunker.estimate_tokens(text) > budget:
            payload_out["logs_relevantes"] = []
            payload_out["historial"] = []
            payload_out["indicadores_extraidos"] = None
            payload_out["osint"] = None
            text = json.dumps(payload_out, ensure_ascii=False)
            if chunker.estimate_tokens(text) > budget:
                raise registry._ai_error("La consulta de chat no cabe en la ventana del modelo.")

    previous_assistant = session.exec(
        select(CampaignChatMessage)
        .where(CampaignChatMessage.campaign_id == campaign_id, CampaignChatMessage.role == "assistant")
        .order_by(CampaignChatMessage.id.desc())
    ).first()
    _emit(progress_cb, "respondiendo", 0, 1, 45)
    res = _run_json_task(
        "chat_campania", system, text, ChatReply, session=session, config=config,
        server_tools=["web_search"] if use_search else None, require_tools=bool(use_search),
        max_tokens_cap=1500, should_stop=should_stop,
    )
    reply: ChatReply = res["validated"]  # type: ignore[assignment]
    answer = (reply.answer or "").strip()
    if not answer:
        raise registry._ai_error("El agente de chat devolvió una respuesta vacía.")
    meta = {
        "sources": reply.sources,
        "contradicts_previous": bool(reply.contradicts_previous),
        "correction_note": reply.correction_note,
        "used_logs": len(payload_out.get("logs_relevantes") or []),
        "web_search": bool(use_search),
    }
    if reply.data_table is not None and reply.data_table.columns:
        meta["data_table"] = reply.data_table.model_dump()
    correction_of = previous_assistant.id if (reply.contradicts_previous and previous_assistant is not None) else None
    assistant = CampaignChatMessage(
        campaign_id=campaign_id,
        analysis_id=analysis.id if analysis is not None else None,
        role="assistant",
        author_username="IA",
        content=answer,
        provider=str(res.get("provider") or ""),
        model=str(res.get("model") or ""),
        sources_json=json.dumps(meta, ensure_ascii=False),
        correction_of_id=correction_of,
        created_at=utcnow(),
    )
    session.add(assistant)
    session.commit()
    session.refresh(assistant)
    _emit(progress_cb, "respondiendo", 1, 1, 95)
    return assistant
