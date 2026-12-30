"""Panel Admin → IA / APIs: perfiles de proveedor (clave cifrada AES-256-GCM),
cadenas de perfiles por tarea, prueba de conexión, listado de modelos, detección
de ventana de contexto, y diagnóstico (trabajos y telemetría)."""
from __future__ import annotations

import json
import logging
import os
from typing import Any

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlmodel import Session, select

from ai import registry
from ai.client import ProviderError
from ai.crypto import KeyCryptoError
from ai.transport import PROVIDER_LABELS, PROVIDERS
from app.auth import require_role
from app.deps import get_db
from app.models import LlmCallLog, LlmJob, LlmTaskConfig, User
from app.templating import render

logger = logging.getLogger("siem.web")

router = APIRouter()

AI_OK_MESSAGES = {
    "saved": "Perfil guardado correctamente.",
    "deleted": "Perfil eliminado.",
    "default": "Perfil predeterminado actualizado.",
    "tasks": "Tareas IA guardadas.",
    "model": "Modelo aplicado al perfil.",
    "context": "Ventana de contexto detectada y guardada.",
    "key_removed": "Clave API guardada eliminada del perfil.",
}


def _chain_for_task(session: Session, task: str, profiles: list[Any]) -> dict[str, Any]:
    row = session.get(LlmTaskConfig, task)
    ids: list[int] = []
    if row is not None:
        try:
            ids = [int(x) for x in json.loads(row.chain_json or "[]")]
        except (TypeError, ValueError):
            ids = []
    by_id = {p.id: p for p in profiles}
    ordered = [by_id[pid] for pid in ids if pid in by_id]
    return {
        "key": task,
        "label": dict(registry.TASKS_CATALOG).get(task, task),
        "ordered": ordered,
        "positions": {p.id: idx + 1 for idx, p in enumerate(ordered)},
        "temperature": float(row.temperature if row is not None and row.temperature is not None else 0.2),
        "think": bool(row.think) if row is not None else False,
    }


def _page(
    request: Request,
    session: Session,
    user: User,
    *,
    ok: str = "",
    error: str | None = None,
    edit_id: int | None = None,
    probe_result: dict[str, Any] | None = None,
    models_result: dict[str, Any] | None = None,
    models_profile_id: int | None = None,
    json_test_result: dict[str, Any] | None = None,
    status_code: int = 200,
):
    profiles = registry.list_profiles(session)
    tasks = [_chain_for_task(session, key, profiles) for key, _ in registry.TASKS_CATALOG]
    edit_profile = registry.get_profile(session, edit_id) if edit_id else None
    jobs = list(session.exec(select(LlmJob).order_by(LlmJob.id.desc()).limit(10)).all())
    calls = list(session.exec(select(LlmCallLog).order_by(LlmCallLog.id.desc()).limit(15)).all())
    secret = (os.environ.get("APP_SECRET_KEY") or "").strip()
    return render(
        request,
        "admin_ai.html",
        {
            "user": user,
            "profiles": profiles,
            "tasks": tasks,
            "edit_profile": edit_profile,
            "providers": [(p, PROVIDER_LABELS.get(p, p)) for p in PROVIDERS],
            "profile_keys": {p.id: registry.profile_has_key(p) for p in profiles},
            "profile_encrypted": {p.id: bool((p.api_key_encrypted or "").strip()) for p in profiles},
            "jobs": jobs,
            "calls": calls,
            "message": AI_OK_MESSAGES.get(ok),
            "error": error,
            "probe_result": probe_result,
            "models_result": models_result,
            "models_profile_id": models_profile_id,
            "json_test_result": json_test_result,
            "has_master_key": bool(secret and secret != "change_me"),
        },
        status_code=status_code,
    )


def _int(value: Any, default: int | None = None) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


@router.get("/admin/ai")
def admin_ai_page(
    request: Request,
    ok: str = "",
    edit: str = "",
    user: User = Depends(require_role("admin")),
    session: Session = Depends(get_db),
):
    edit_id = _int(edit)
    if edit_id is not None and registry.get_profile(session, edit_id) is None:
        edit_id = None
    return _page(request, session, user, ok=ok, edit_id=edit_id)


@router.post("/admin/ai/profiles/save")
def admin_ai_profile_save(
    request: Request,
    id: str = Form(""),
    name: str = Form(""),
    provider: str = Form("custom"),
    api_url: str = Form(""),
    model: str = Form(""),
    api_key: str = Form(""),
    api_key_env: str = Form(""),
    max_tokens: str = Form("2048"),
    context_tokens: str = Form("0"),
    max_input_tokens: str = Form("0"),
    timeout: str = Form("120"),
    is_default: str = Form(""),
    web_search: str = Form(""),
    remove_key: str = Form(""),
    user: User = Depends(require_role("admin")),
    session: Session = Depends(get_db),
):
    profile_id = _int(id)
    raw_max, raw_ctx, raw_timeout = _int(max_tokens), _int(context_tokens), _int(timeout)
    raw_max_input = _int(max_input_tokens)
    try:
        profile = registry.save_profile(
            session,
            profile_id=profile_id,
            name=name,
            provider=provider,
            api_url=api_url,
            model=model,
            api_key=(api_key or None) if (api_key or "").strip() else None,
            api_key_env=api_key_env,
            max_tokens=2048 if raw_max is None else raw_max,
            context_tokens=0 if raw_ctx is None else raw_ctx,
            max_input_tokens=0 if raw_max_input is None else raw_max_input,
            timeout=120 if raw_timeout is None else raw_timeout,
            is_default=bool(is_default),
            web_search=bool(web_search),
        )
        if remove_key and profile_id:
            profile.api_key_encrypted = ""
            session.add(profile)
            session.commit()
    except (registry.ConfigError, KeyCryptoError) as exc:
        return _page(request, session, user, error=str(exc), edit_id=profile_id, status_code=400)
    return RedirectResponse("/admin/ai?ok=saved", status_code=303)


@router.post("/admin/ai/profiles/{profile_id}/delete")
def admin_ai_profile_delete(
    profile_id: int,
    request: Request,
    user: User = Depends(require_role("admin")),
    session: Session = Depends(get_db),
):
    try:
        registry.delete_profile(session, profile_id)
    except registry.ConfigError as exc:
        return _page(request, session, user, error=str(exc), status_code=400)
    return RedirectResponse("/admin/ai?ok=deleted", status_code=303)


@router.post("/admin/ai/profiles/{profile_id}/default")
def admin_ai_profile_default(
    profile_id: int,
    user: User = Depends(require_role("admin")),
    session: Session = Depends(get_db),
):
    try:
        registry.set_default_profile(session, profile_id)
    except registry.ConfigError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return RedirectResponse("/admin/ai?ok=default", status_code=303)


@router.post("/admin/ai/profiles/{profile_id}/test")
def admin_ai_profile_test(
    profile_id: int,
    request: Request,
    user: User = Depends(require_role("admin")),
    session: Session = Depends(get_db),
):
    profile = registry.get_profile(session, profile_id)
    if profile is None:
        raise HTTPException(status_code=404, detail="Perfil no encontrado")
    try:
        result = registry.probe_profile(profile)
        probe = {"ok": True, "profile": profile.name, **result}
    except ProviderError as exc:
        probe = {"ok": False, "profile": profile.name, "detail": str(exc)}
    except Exception as exc:  # noqa: BLE001
        probe = {"ok": False, "profile": profile.name, "detail": f"{type(exc).__name__}: {exc}"}
    return _page(request, session, user, probe_result=probe)


@router.post("/admin/ai/profiles/{profile_id}/json-test")
def admin_ai_profile_json_test(
    profile_id: int,
    request: Request,
    user: User = Depends(require_role("admin")),
    session: Session = Depends(get_db),
):
    """Prueba el perfil con un trozo sintético y el esquema real del extractor."""
    profile = registry.get_profile(session, profile_id)
    if profile is None:
        raise HTTPException(status_code=404, detail="Perfil no encontrado")
    result = registry.test_profile_extraction(profile)
    return _page(request, session, user, json_test_result=result)


@router.post("/admin/ai/profiles/{profile_id}/models")
def admin_ai_profile_models(
    profile_id: int,
    request: Request,
    user: User = Depends(require_role("admin")),
    session: Session = Depends(get_db),
):
    profile = registry.get_profile(session, profile_id)
    if profile is None:
        raise HTTPException(status_code=404, detail="Perfil no encontrado")
    try:
        result = registry.list_models_for_profile(profile)
    except ProviderError as exc:
        return _page(request, session, user, error=f"No se pudieron listar los modelos de {profile.name}: {exc}", models_profile_id=profile.id)
    except Exception as exc:  # noqa: BLE001
        return _page(request, session, user, error=f"No se pudieron listar los modelos de {profile.name}: {type(exc).__name__}: {exc}", models_profile_id=profile.id)
    return _page(request, session, user, models_result=result, models_profile_id=profile.id)


@router.post("/admin/ai/profiles/{profile_id}/apply-model")
def admin_ai_profile_apply_model(
    profile_id: int,
    model: str = Form(""),
    context: str = Form(""),
    user: User = Depends(require_role("admin")),
    session: Session = Depends(get_db),
):
    profile = registry.get_profile(session, profile_id)
    if profile is None:
        raise HTTPException(status_code=404, detail="Perfil no encontrado")
    model = (model or "").strip()
    if not model:
        return _page(request, session, user, error="Selecciona un modelo.", status_code=400)
    profile.model = model
    ctx = _int(context, 0) or 0
    if ctx > 0 and int(profile.context_tokens or 0) == 0:
        profile.context_tokens = ctx
    session.add(profile)
    session.commit()
    return RedirectResponse("/admin/ai?ok=model", status_code=303)


@router.post("/admin/ai/profiles/{profile_id}/detect")
def admin_ai_profile_detect(
    profile_id: int,
    request: Request,
    user: User = Depends(require_role("admin")),
    session: Session = Depends(get_db),
):
    profile = registry.get_profile(session, profile_id)
    if profile is None:
        raise HTTPException(status_code=404, detail="Perfil no encontrado")
    try:
        ctx = registry.detect_context_for_profile(profile)
    except ProviderError as exc:
        return _page(request, session, user, error=f"No se pudo detectar la ventana: {exc}", status_code=200)
    if ctx <= 0:
        return _page(
            request, session, user,
            error="No se pudo detectar la ventana del modelo (el servidor no publica /props y el modelo no es conocido). Indícala a mano en context_tokens.",
            status_code=200,
        )
    profile.context_tokens = int(ctx)
    session.add(profile)
    session.commit()
    return RedirectResponse("/admin/ai?ok=context", status_code=303)


@router.post("/admin/ai/tasks/save")
async def admin_ai_tasks_save(
    request: Request,
    user: User = Depends(require_role("admin")),
    session: Session = Depends(get_db),
):
    form = await request.form()
    profiles = registry.list_profiles(session)
    try:
        for task in registry.TASK_KEYS:
            pairs: list[tuple[int, int]] = []
            for profile in profiles:
                raw = form.get(f"order_{task}_{profile.id}", "")
                order = _int(raw)
                if order is not None and order > 0:
                    pairs.append((order, int(profile.id)))
            pairs.sort(key=lambda item: (item[0], item[1]))
            chain = [pid for _, pid in pairs]
            # Compatibilidad: si el formulario no trae nada de esta tarea (POST parcial),
            # se conserva su cadena actual en vez de fallar.
            has_task_fields = any(k.startswith(f"order_{task}_") or k == f"temp_{task}" for k in form.keys())
            if not has_task_fields and not chain:
                continue
            if not chain:
                raise registry.ConfigError(f"La tarea «{task}» necesita al menos un perfil en la cadena.")
            temp_raw = form.get(f"temp_{task}", "0.2")
            try:
                temperature = float(str(temp_raw).replace(",", "."))
            except (TypeError, ValueError):
                raise registry.ConfigError(f"Temperatura no válida en «{task}».")
            think = bool(form.get(f"think_{task}"))
            registry.save_task_config(session, task, chain, temperature, think)
    except registry.ConfigError as exc:
        return _page(request, session, user, error=str(exc), status_code=400)
    return RedirectResponse("/admin/ai?ok=tasks", status_code=303)
