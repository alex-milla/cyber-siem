"""Configuración IA en SQLite (perfiles con clave cifrada, tareas), ejecución con
presupuesto de contexto/pipeline y cerrojo global.

- `seed_from_yaml_if_empty()`: importa `config/ai.yaml` la primera vez.
- `execute_task()`: resuelve la cadena de perfiles de la tarea, ajusta cada
  llamada a la ventana del modelo (`window_fit`) y, para tareas de texto con
  contexto grande, usa el pipeline map-reduce (`ai/pipeline.py`) para que todo
  quepa en modelos locales pequeños.
- `llm_lock()`: cerrojo global (SQLite, con TTL) para que web, timers y CLI no
  usen la GPU a la vez.
"""
from __future__ import annotations

import contextlib
import json
import logging
import os
import threading
import time
from typing import Any, Iterator

import yaml
from pydantic import ValidationError as PydanticValidationError
from sqlmodel import select

from ai.client import (
    AiProvider,
    detect_provider_context,
    list_provider_models,
    probe_provider,
)
from ai.crypto import KeyCryptoError, decrypt_secret, encrypt_secret
from ai.transport import (
    PROVIDERS,
    estimate_tokens,
    extract_json_block,
    is_public_provider,
    is_timeout_or_context_error,
    known_context_window,
    strip_thinking,
    window_fit,
)
from app.timeutils import ch_param, ensure_utc, iso_z, utcnow
from config_loader import BASE_DIR

logger = logging.getLogger("siem.ai.registry")

TASKS_CATALOG: list[tuple[str, str]] = [
    ("analisis_profundo", "Informe de campaña · agente analista"),
    ("extraccion_indicadores", "Extracción de indicadores de logs (agente, por trozos)"),
    ("osint_campania", "Investigación OSINT con búsqueda web (agente)"),
    ("chat_campania", "Chat de ampliación de campaña (agente)"),
    ("triage_diario", "Triaje diario de campañas (siem-triage 06:15)"),
    ("resumen_informe", "Resumen ejecutivo del informe semanal"),
    ("consulta_adhoc", "Consultas ad-hoc en lenguaje natural (/consultas)"),
]
TASK_KEYS = [t for t, _ in TASKS_CATALOG]
_WINDOW_CACHE: dict[tuple, int] = {}
_LOCK_THREAD = threading.Lock()


class ConfigError(ValueError):
    """Configuración IA inválida (nombre duplicado, campos fuera de rango...)."""


# --------------------------------------------------------------------------- perfiles


def list_profiles(session: Any) -> list[Any]:
    from app.models import LlmProfile

    return list(session.exec(select(LlmProfile).order_by(LlmProfile.name)).all())


def get_profile(session: Any, profile_id: int | None) -> Any | None:
    from app.models import LlmProfile

    if profile_id is None:
        return None
    return session.get(LlmProfile, int(profile_id))


def profile_api_key(profile: Any) -> str:
    """Clave efectiva del perfil: la cifrada en BD o, si no hay, la variable de entorno."""
    enc = (getattr(profile, "api_key_encrypted", "") or "").strip()
    if enc:
        try:
            value = decrypt_secret(enc)
            if value:
                return value
        except KeyCryptoError as exc:
            logger.warning("perfil %s: %s", getattr(profile, "name", "?"), exc)
    env_name = (getattr(profile, "api_key_env", "") or "").strip()
    if env_name:
        raw = os.environ.get(env_name, "")
        if raw.strip() and raw.strip() != "change_me":
            return raw.strip()
    return ""


def profile_has_key(profile: Any) -> bool:
    return bool(profile_api_key(profile))


def _provider_kind_from_yaml(name: str, pcfg: dict[str, Any]) -> str:
    base = str(pcfg.get("base_url") or "").lower()
    if "anthropic.com" in base:
        return "anthropic"
    if "openai.azure.com" in base:
        return "azure"
    if "api.openai.com" in base:
        return "openai"
    if "mistral.ai" in base:
        return "mistral"
    if "generativelanguage.googleapis.com" in base:
        return "gemini"
    if "nvidia.com" in base:
        return "nvidia"
    if "meta.ai" in base:
        return "meta"
    if "ollama.com" in base:
        return "ollama_cloud"
    return "custom"


def seed_from_yaml_if_empty(session: Any) -> bool:
    """Importa `config/ai.yaml` a las tablas IA si aún no hay perfiles."""
    from app.models import LlmProfile, LlmTaskConfig

    if session.exec(select(LlmProfile)).first() is not None:
        return False
    path = BASE_DIR / "config" / "ai.yaml"
    if not path.is_file():
        return False
    try:
        cfg = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        logger.warning("no se pudo leer %s para la semilla IA: %s", path, exc)
        return False
    if not isinstance(cfg, dict):
        return False
    providers_cfg = cfg.get("providers") if isinstance(cfg.get("providers"), dict) else {}
    profiles: dict[tuple[str, str], Any] = {}
    used_names: set[str] = set()
    now = utcnow()

    def ensure_profile(pname: str, model: str) -> Any | None:
        key = (pname, model)
        if key in profiles:
            return profiles[key]
        pcfg = providers_cfg.get(pname)
        if not isinstance(pcfg, dict):
            return None
        base = str(pcfg.get("base_url") or "")
        env_name = str(pcfg.get("api_key_env") or "")
        env_val = os.environ.get(env_name, "") if env_name else ""
        encrypted = ""
        if env_val.strip() and env_val.strip() != "change_me":
            try:
                encrypted = encrypt_secret(env_val.strip())
            except KeyCryptoError as exc:
                logger.warning("semilla IA: no se pudo cifrar la clave de %s (%s); se usará %s", pname, exc, env_name)
        models = pcfg.get("models") if isinstance(pcfg.get("models"), list) else []
        first_model = str(models[0]) if models else model
        raw_name = pname if model == first_model else f"{pname}:{model}"
        name = raw_name[:80]
        suffix = 2
        while name in used_names:
            name = f"{raw_name[:74]} ({suffix})"
            suffix += 1
        used_names.add(name)
        profile = LlmProfile(
            name=name,
            provider=_provider_kind_from_yaml(pname, pcfg),
            api_url=base,
            api_key_encrypted=encrypted,
            api_key_env=env_name,
            model=model,
            max_tokens=2048,
            context_tokens=0,
            max_input_tokens=int(pcfg.get("max_input_tokens") or (
                8192 if str(pcfg.get("privacy") or "").lower() == "local" else 0
            )),
            timeout=int(pcfg.get("timeout") or 300),
            is_default=not profiles,
            web_search=bool(pcfg.get("web_search")) or "unsloth" in pname.lower(),
            created_at=now,
            updated_at=now,
        )
        session.add(profile)
        session.flush()
        profiles[key] = profile
        return profile

    for pname, pcfg in providers_cfg.items():
        if not isinstance(pcfg, dict):
            continue
        models = pcfg.get("models") if isinstance(pcfg.get("models"), list) else []
        if models:
            ensure_profile(str(pname), str(models[0]))

    tasks_cfg = cfg.get("tasks") if isinstance(cfg.get("tasks"), dict) else {}
    for task_name, tcfg in tasks_cfg.items():
        if not isinstance(tcfg, dict):
            continue
        chain = tcfg.get("chain") if isinstance(tcfg.get("chain"), list) else []
        ids: list[int] = []
        for entry in chain:
            pname, sep, model = str(entry).partition(":")
            if not sep:
                continue
            profile = ensure_profile(pname.strip(), model.strip())
            if profile is not None and int(profile.id) not in ids:
                ids.append(int(profile.id))
        if ids and task_name not in TASK_KEYS:
            # Solo las tareas conocidas por el código se usan; se importan igualmente si aparecen
            pass
        if ids:
            session.add(LlmTaskConfig(
                task=str(task_name), chain_json=json.dumps(ids),
                temperature=float(tcfg.get("temperature", 0.2)), think=False, updated_at=now,
            ))
    session.commit()
    logger.info("semilla IA importada de config/ai.yaml: %d perfiles, %d tareas", len(profiles), len(tasks_cfg))
    return True


def ensure_agent_tasks(session: Any) -> None:
    """Crea las filas de tarea que falten (p. ej. tras actualizar a v0.0.0.9).

    Usa la cadena de `analisis_profundo` (o el perfil predeterminado) y, para OSINT,
    adelanta los perfiles con `web_search` activo. No pisa cadenas existentes.
    """
    from app.models import LlmProfile, LlmTaskConfig

    existing = {str(r.task) for r in session.exec(select(LlmTaskConfig)).all()}
    # Solo las tareas nuevas de agentes; las históricas sin cadena siguen cayendo
    # al perfil predeterminado (comportamiento previo).
    missing = [task for task in ("extraccion_indicadores", "osint_campania", "chat_campania",
                                 "informe_a_medida")
               if task not in existing]
    if not missing:
        return
    profiles = list_profiles(session)
    if not profiles:
        return
    default = next((p for p in profiles if p.is_default), profiles[0])
    base_row = session.get(LlmTaskConfig, "analisis_profundo")
    base_ids = _chain_ids(base_row) if base_row is not None else []
    valid_ids = {int(p.id) for p in profiles}
    base_ids = [pid for pid in base_ids if pid in valid_ids] or [int(default.id)]
    flagged = [int(p.id) for p in profiles if getattr(p, "web_search", False)]
    now = utcnow()
    for task in missing:
        ids = list(base_ids)
        if task == "osint_campania" and flagged:
            ids = flagged + [pid for pid in ids if pid not in flagged]
        temp = 0.2
        if task == "chat_campania":
            temp = 0.3
        session.add(LlmTaskConfig(task=task, chain_json=json.dumps(ids), temperature=temp, think=False, updated_at=now))
    session.commit()


def ensure_ai_ready(session: Any) -> None:
    seed_from_yaml_if_empty(session)
    ensure_agent_tasks(session)


def save_profile(
    session: Any,
    *,
    profile_id: int | None = None,
    name: str,
    provider: str,
    api_url: str = "",
    model: str = "",
    api_key: str | None = None,
    api_key_env: str = "",
    max_tokens: int = 2048,
    context_tokens: int = 0,
    max_input_tokens: int = 0,
    timeout: int = 120,
    is_default: bool = False,
    web_search: bool = False,
) -> Any:
    """Crea o actualiza un perfil IA. `api_key=None` conserva la clave existente."""
    from app.models import LlmProfile

    name = (name or "").strip()
    provider = (provider or "").strip().lower()
    api_url = (api_url or "").strip().rstrip("/")
    model = (model or "").strip()
    api_key_env = (api_key_env or "").strip()
    if not name or len(name) > 80:
        raise ConfigError("El nombre del perfil es obligatorio (máx. 80 caracteres).")
    if provider not in PROVIDERS:
        raise ConfigError(f"Proveedor no válido: {provider!r}")
    try:
        max_tokens = int(max_tokens)
        context_tokens = int(context_tokens)
        max_input_tokens = int(max_input_tokens)
        timeout = int(timeout)
    except (TypeError, ValueError):
        raise ConfigError("max_tokens, context_tokens, max_input_tokens y timeout deben ser enteros.")
    if not (1 <= max_tokens <= 32768):
        raise ConfigError("max_tokens debe estar entre 1 y 32768.")
    if not (0 <= context_tokens <= 2_000_000):
        raise ConfigError("context_tokens debe estar entre 0 (auto) y 2.000.000.")
    if not (0 <= max_input_tokens <= 2_000_000):
        raise ConfigError("max_input_tokens debe estar entre 0 (auto) y 2.000.000.")
    if not (5 <= timeout <= 3600):
        raise ConfigError("timeout debe estar entre 5 y 3600 segundos.")
    if provider != "azure" and not model:
        raise ConfigError("El modelo es obligatorio (en Azure, el nombre del deployment).")
    existing = session.get(LlmProfile, int(profile_id)) if profile_id else None
    clash = session.exec(select(LlmProfile).where(LlmProfile.name == name)).first()
    if clash is not None and (existing is None or clash.id != existing.id):
        raise ConfigError(f"Ya existe un perfil llamado «{name}».")
    now = utcnow()
    if existing is None:
        profile = LlmProfile(name=name, created_at=now, updated_at=now)
    else:
        profile = existing
    profile.name = name
    profile.provider = provider
    profile.api_url = api_url
    profile.model = model
    profile.api_key_env = api_key_env
    profile.max_tokens = max_tokens
    profile.context_tokens = context_tokens
    profile.max_input_tokens = max_input_tokens
    profile.timeout = timeout
    profile.web_search = bool(web_search)
    profile.updated_at = now
    if api_key is not None and api_key != "":
        profile.api_key_encrypted = encrypt_secret(api_key.strip())
    if is_default:
        for other in session.exec(select(LlmProfile)).all():
            if other.id != profile.id and other.is_default:
                other.is_default = False
                session.add(other)
        profile.is_default = True
    session.add(profile)
    session.flush()
    if session.exec(select(LlmProfile).where(LlmProfile.is_default == True)).first() is None:  # noqa: E712
        profile.is_default = True
        session.add(profile)
    session.commit()
    session.refresh(profile)
    return profile


def set_default_profile(session: Any, profile_id: int) -> None:
    from app.models import LlmProfile

    target = session.get(LlmProfile, int(profile_id))
    if target is None:
        raise ConfigError("Perfil no encontrado.")
    for other in session.exec(select(LlmProfile)).all():
        value = other.id == target.id
        if other.is_default != value:
            other.is_default = value
            session.add(other)
    session.commit()


def _chain_ids(row: Any) -> list[int]:
    try:
        data = json.loads(row.chain_json or "[]")
        return [int(x) for x in data] if isinstance(data, list) else []
    except (TypeError, ValueError):
        return []


def save_task_config(session: Any, task: str, profile_ids: list[int], temperature: float, think: bool) -> None:
    from app.models import LlmProfile, LlmTaskConfig

    if task not in TASK_KEYS:
        raise ConfigError(f"Tarea IA no válida: {task!r}")
    ids: list[int] = []
    for pid in profile_ids:
        profile = session.get(LlmProfile, int(pid))
        if profile is not None and int(profile.id) not in ids:
            ids.append(int(profile.id))
    if not ids:
        raise ConfigError(f"La tarea «{task}» necesita al menos un perfil en la cadena.")
    try:
        temperature = float(temperature)
    except (TypeError, ValueError):
        raise ConfigError("Temperatura no válida.")
    if not (0.0 <= temperature <= 2.0):
        raise ConfigError("La temperatura debe estar entre 0 y 2.")
    row = session.get(LlmTaskConfig, task)
    if row is None:
        row = LlmTaskConfig(task=task)
    row.chain_json = json.dumps(ids)
    row.temperature = temperature
    row.think = bool(think)
    row.updated_at = utcnow()
    session.add(row)
    session.commit()


def delete_profile(session: Any, profile_id: int) -> None:
    from app.models import LlmProfile, LlmTaskConfig

    profile = session.get(LlmProfile, int(profile_id))
    if profile is None:
        raise ConfigError("Perfil no encontrado.")
    # Quitar de las cadenas; si alguna tarea se queda vacía, impedir el borrado
    changes: list[Any] = []
    for row in session.exec(select(LlmTaskConfig)).all():
        ids = _chain_ids(row)
        if profile.id in ids:
            remaining = [pid for pid in ids if pid != profile.id]
            if not remaining:
                raise ConfigError(f"No se puede borrar: la tarea «{row.task}» se quedaría sin perfiles.")
            changes.append((row, remaining))
    for row, remaining in changes:
        row.chain_json = json.dumps(remaining)
        row.updated_at = utcnow()
        session.add(row)
    if profile.is_default:
        replacement = next((p for p in list_profiles(session) if p.id != profile.id), None)
        if replacement is not None:
            replacement.is_default = True
            session.add(replacement)
    session.delete(profile)
    session.commit()


def task_config(session: Any, task: str) -> dict[str, Any]:
    """Config efectiva de una tarea: {profiles, temperature, think}."""
    from app.models import LlmProfile, LlmTaskConfig

    ensure_ai_ready(session)
    row = session.get(LlmTaskConfig, task)
    profiles: list[Any] = []
    temperature = 0.2
    think = False
    if row is not None:
        for pid in _chain_ids(row):
            profile = session.get(LlmProfile, pid)
            if profile is not None:
                profiles.append(profile)
        temperature = float(row.temperature if row.temperature is not None else 0.2)
        think = bool(row.think)
    if not profiles:
        default = session.exec(select(LlmProfile).where(LlmProfile.is_default == True)).first()  # noqa: E712
        if default is None:
            default = session.exec(select(LlmProfile).order_by(LlmProfile.id)).first()
        if default is not None:
            profiles = [default]
    return {"profiles": profiles, "temperature": temperature, "think": think}


# --------------------------------------------------------------------------- ventana / cfg de proveedor


def build_provider_cfg(profile: Any, *, think: bool, max_tokens: int | None = None, timeout: float | None = None) -> dict[str, Any]:
    privacy = "public" if is_public_provider(profile.provider, profile.api_url) else "local"
    return {
        "provider": profile.provider,
        "base_url": profile.api_url,
        "api_url": profile.api_url,
        "api_key_env": profile.api_key_env,
        "api_key": profile_api_key(profile),
        "privacy": privacy,
        "redact": privacy == "public",
        "timeout": float(timeout if timeout is not None else (profile.timeout or 120)),
        "think": bool(think),
        "max_tokens": int(max_tokens if max_tokens is not None else (profile.max_tokens or 2048)),
        "max_tokens_cap": int(profile.max_tokens or 2048),
        "model": profile.model,
        "context_tokens": int(profile.context_tokens or 0),
    }


def profile_window_tokens(profile: Any, cfg: dict[str, Any] | None = None) -> int:
    declared = int(getattr(profile, "context_tokens", 0) or 0)
    if declared > 0:
        return declared
    key = (profile.provider, profile.api_url, profile.model)
    if key in _WINDOW_CACHE:
        return _WINDOW_CACHE[key]
    cfg = cfg or build_provider_cfg(profile, think=False)
    ctx = 0
    try:
        ctx = detect_provider_context(cfg, timeout=2.0)
    except Exception:  # noqa: BLE001
        ctx = 0
    if not ctx and is_public_provider(profile.provider, profile.api_url):
        # Las ventanas "conocidas" (p. ej. nvidia=128K) solo valen para la nube;
        # en un servidor local pequeño sobrestimarían el contexto.
        ctx = known_context_window(profile.model)
    _WINDOW_CACHE[key] = int(ctx or 0)
    return int(ctx or 0)


# --------------------------------------------------------------------------- cerrojo / telemetría


@contextlib.contextmanager
def llm_lock(session: Any, owner: str, task_name: str, *, ttl: float = 1800.0, wait: float | None = None) -> Iterator[None]:
    """Cerrojo global de IA (fila única `llm_lock`, TTL). Lanza AiError si no se obtiene."""
    from app.models import LlmLock

    wait_s = float(os.environ.get("LLM_LOCK_WAIT", "120") if wait is None else wait)
    deadline = time.monotonic() + max(0.0, wait_s)
    with _LOCK_THREAD:
        while True:
            row = session.get(LlmLock, 1)
            now = time.time()
            if row is None or not row.owner or float(row.expires_at or 0) < now or row.owner == owner:
                if row is None:
                    row = LlmLock(id=1)
                row.owner = owner
                row.task_name = task_name
                row.started_at = utcnow()
                row.expires_at = now + ttl
                session.add(row)
                session.commit()
                break
            if time.monotonic() >= deadline:
                busy = f"{row.owner} · {row.task_name}" if row else "otro proceso"
                raise _ai_error(f"Otro trabajo de IA está en curso ({busy}). Inténtalo de nuevo en unos minutos.")
            session.expire_all()
            time.sleep(0.25)
    try:
        yield
    finally:
        try:
            row = session.get(LlmLock, 1)
            if row is not None and row.owner == owner:
                row.owner = ""
                row.task_name = ""
                row.expires_at = 0.0
                session.add(row)
                session.commit()
        except Exception:  # noqa: BLE001
            try:
                session.rollback()
            except Exception:
                pass


def log_call(session: Any, *, task: str, profile: str, provider: str, model: str, ms: int,
             prompt_tokens_est: int, max_tokens: int, ok: bool, error: str | None,
             repair_attempts: int = 0) -> None:
    from app.models import LlmCallLog

    try:
        session.add(LlmCallLog(
            task=task, profile=profile[:120], provider=provider[:40], model=model[:200], ms=int(ms),
            prompt_tokens_est=int(prompt_tokens_est), max_tokens=int(max_tokens), ok=bool(ok),
            repair_attempts=int(repair_attempts or 0),
            error=(error[:500] if error else None), created_at=utcnow(),
        ))
        session.commit()
    except Exception:  # noqa: BLE001 - la telemetría nunca rompe la llamada
        try:
            session.rollback()
        except Exception:
            pass


# --------------------------------------------------------------------------- ejecución


def _ai_error(message: str) -> Exception:
    from ai.router import AiError

    return AiError(message)


def _clean_text(raw: str) -> str:
    text = (raw or "").strip()
    if not text:
        raise ValueError("respuesta vacía")
    if text.startswith("```") and text.endswith("```") and text.count("```") == 2:
        lines = text.splitlines()
        text = "\n".join(lines[1:-1]).strip() or text
    return text


JSON_LIST_WRAP = {
    "extraccion_indicadores": "indicators",
    "osint_campania": "findings",
}


SCHEMA_REQUIRED_KEYS: dict[str, tuple[str, ...]] = {
    "analisis_profundo": ("verdict", "campaign_type", "severity", "narrative", "false_positive_risk"),
    "chat_campania": ("answer",),
    "triage_diario": ("priority",),
}
SCHEMA_NAMES = {
    "analisis_profundo": "CampaignAnalysis",
    "chat_campania": "ChatReply",
    "triage_diario": "TriageSummary",
}


def _preview(value: Any, limit: int = 200) -> str:
    return str(value)[:limit].replace("\n", " ")


def _missing_required(task: str, data: dict[str, Any]) -> list[str]:
    required = SCHEMA_REQUIRED_KEYS.get(task) or ()
    return [key for key in required if key not in data]


def _shape_error(task: str, data: Any, detail: str = "") -> ValueError:
    name = SCHEMA_NAMES.get(task, "objeto")
    extra = f" {detail}" if detail else ""
    return ValueError(
        f"el JSON no tiene forma de {name} (recibido tipo {type(data).__name__}: {_preview(data)!r}).{extra}"
    )


def _unwrap_json_for_schema(task: str, data: Any) -> dict[str, Any]:
    """Normaliza respuestas JSON con forma inesperada de modelos pequeños.

    Acepta: string doblemente codificado, array `[{...}]` (eligiendo un objeto con
    las claves mínimas de la tarea, no un indicador suelto), array de objetos para
    tareas de lista (envoltorio) y dict con la forma esperada.
    """
    # JSON dentro de un string (doble codificación)
    for _ in range(2):
        if isinstance(data, str):
            text = data.strip()
            if not text or text[0] not in "[{\"":
                break
            try:
                data = json.loads(text)
            except ValueError:
                break
        else:
            break
    if isinstance(data, dict):
        missing = _missing_required(task, data)
        if missing:
            raise _shape_error(task, data, f"faltan claves: {', '.join(missing)}.")
        return data
    if isinstance(data, list):
        wrap_key = JSON_LIST_WRAP.get(task)
        if wrap_key:
            return {wrap_key: data}
        required = SCHEMA_REQUIRED_KEYS.get(task) or ()
        dicts = [item for item in data if isinstance(item, dict)]
        if dicts:
            # 1) candidato que tenga todas las claves obligatorias de la tarea
            for item in dicts:
                if required and not _missing_required(task, item):
                    return item
            # 2) si la tarea no exige claves, preferir el que tenga claves conocidas
            if not required:
                preferred = {"verdict", "campaign_type", "narrative", "summary", "answer", "findings", "status"}
                for item in dicts:
                    if preferred & set(item.keys()):
                        return item
                return dicts[0]
        detail = (f"ningún elemento de la lista las tiene todas; faltan claves: {', '.join(required)}."
                  if required else "lista sin objetos utilizables.")
        raise _shape_error(task, data, detail)
    raise ValueError(
        f"el JSON de la respuesta no es un objeto (tipo {type(data).__name__}; inicio: {_preview(data)!r})"
    )


def _transform(mode: str, validators: dict[str, type] | None, task: str, raw: str) -> dict[str, Any]:
    if mode == "json":
        schema = (validators or {}).get(task)
        if schema is None:
            raise _ai_error(f"Sin esquema de validación para la tarea: {task}")
        data = extract_json_block(raw)
        data = _unwrap_json_for_schema(task, data)
        return {"validated": schema.model_validate(data)}
    return {"text": _clean_text(raw)}


def _is_repairable(exc: Exception) -> bool:
    """Errores de formato JSON/validación que merecen un reintento correctivo."""
    if isinstance(exc, PydanticValidationError):
        return True
    if isinstance(exc, ValueError):
        msg = str(exc).lower()
        return any(token in msg for token in ("json", "objeto", "validation", "field required", "input should"))
    return False


def _call_chain_once(
    profiles: list[Any], task: str, system: str, user: str, *, temperature: float, think: bool,
    mode: str, validators: dict[str, type] | None, session: Any,
    max_tokens_cap: int | None = None, on_profile_error: Any = None,
    server_tools: list[str] | None = None, require_tools: bool = False,
) -> dict[str, Any]:
    """Prueba la cadena de perfiles para una llamada concreta (con window_fit por perfil).

    Si un modelo local devuelve JSON ausente o inválido, hace un único reintento
    correctivo sobre el mismo perfil antes de pasar al siguiente eslabón.
    """
    errors: list[str] = []
    tools_used = False
    for profile in profiles:
        cap = int(profile.max_tokens or 2048)
        if max_tokens_cap is not None:
            cap = min(cap, int(max_tokens_cap))
        cfg = build_provider_cfg(profile, think=think, max_tokens=cap)
        # Herramientas de servidor (Unsloth web_search): solo en perfiles locales marcados.
        if (
            server_tools
            and bool(getattr(profile, "web_search", False))
            and not is_public_provider(profile.provider, profile.api_url)
            and profile.provider in ("custom", "ollama")
        ):
            cfg["server_tools"] = list(server_tools)
        elif require_tools:
            msg = f"{profile.name} ({profile.provider}): sin búsqueda web habilitada (marca «Búsqueda web» en el perfil)"
            errors.append(msg)
            logger.warning("IA tarea=%s eslabón omitido: %s", task, msg)
            continue
        window = profile_window_tokens(profile, cfg)
        fit = window_fit(system, user, cap, window)
        cfg["max_tokens"] = fit["max_tokens"]
        t0 = time.monotonic()
        logged_attempt = False
        repair_attempted = False
        try:
            provider = AiProvider(profile.name, cfg)
            raw = provider.chat(fit["system"], fit["user"], profile.model, temperature, json_mode=(mode == "json"))
            try:
                result = _transform(mode, validators, task, raw)
                final_fit = fit
                final_cap = cap
            except Exception as exc:
                if mode != "json" or not _is_repairable(exc):
                    raise
                repair_attempted = True
                log_call(
                    session, task=task, profile=profile.name, provider=profile.provider, model=profile.model,
                    ms=int((time.monotonic() - t0) * 1000), prompt_tokens_est=fit["prompt_tokens"],
                    max_tokens=fit["max_tokens"], ok=False,
                    error=f"reparación: {type(exc).__name__}: {exc}"[:500],
                    repair_attempts=0,
                )
                logged_attempt = True
                logger.info("IA tarea=%s: respuesta JSON inválida en %s (%s); reintento reparador", task, profile.name, exc)
                repair_system = (
                    str(fit["system"]).rstrip()
                    + "\n\nCORRECCIÓN OBLIGATORIA: la respuesta anterior no cumplió el formato JSON esperado "
                    + f"({type(exc).__name__}: {str(exc)[:300]}). "
                    + "Devuelve EXCLUSIVAMENTE un único objeto JSON {...} (nunca un array [...]), "
                    + "con el esquema pedido, sin texto adicional ni vallas de código."
                ).strip()
                retry_cap = int(min(int(profile.max_tokens or cap), max(int(cap), int(cap * 1.5))))
                fit2 = window_fit(repair_system, fit["user"], retry_cap, window)
                cfg2 = dict(cfg)
                cfg2["max_tokens"] = fit2["max_tokens"]
                provider = AiProvider(profile.name, cfg2)
                raw2 = provider.chat(fit2["system"], fit2["user"], profile.model, temperature, json_mode=True)
                try:
                    result = _transform(mode, validators, task, raw2)
                except Exception as exc2:
                    log_call(
                        session, task=task, profile=profile.name, provider=profile.provider, model=profile.model,
                        ms=int((time.monotonic() - t0) * 1000), prompt_tokens_est=fit2["prompt_tokens"],
                        max_tokens=fit2["max_tokens"], ok=False,
                        error=f"reparación falló: {type(exc2).__name__}: {exc2}"[:500],
                        repair_attempts=1,
                    )
                    raise exc2 from exc
                final_fit = fit2
                final_cap = retry_cap
            log_call(
                session, task=task, profile=profile.name, provider=profile.provider, model=profile.model,
                ms=int((time.monotonic() - t0) * 1000), prompt_tokens_est=final_fit["prompt_tokens"],
                max_tokens=final_fit["max_tokens"], ok=True, error=None,
                repair_attempts=1 if repair_attempted else 0,
            )
            tools_used = bool(cfg.get("server_tools"))
            return {
                "provider": profile.name, "profile_id": profile.id, "provider_kind": profile.provider,
                "model": profile.model, "clipped": final_fit["clipped"], "notice": final_fit["notice"],
                "prompt_tokens_est": final_fit["prompt_tokens"], "max_tokens": final_fit["max_tokens"],
                "window": window, "tools_used": tools_used,
                "repair_attempts": 1 if repair_attempted else 0, **result,
            }
        except Exception as exc:  # noqa: BLE001
            suffix = " (tras reintento de reparación)" if repair_attempted else ""
            msg = f"{profile.name}:{profile.model} -> {type(exc).__name__}: {exc}{suffix}"
            errors.append(msg)
            logger.warning("IA tarea=%s eslabón falló: %s", task, msg)
            if not logged_attempt:
                log_call(
                    session, task=task, profile=profile.name, provider=profile.provider, model=profile.model,
                    ms=int((time.monotonic() - t0) * 1000), prompt_tokens_est=fit["prompt_tokens"],
                    max_tokens=fit["max_tokens"], ok=False, error=f"{type(exc).__name__}: {exc}",
                    repair_attempts=1 if repair_attempted else 0,
                )
            if on_profile_error is not None:
                try:
                    on_profile_error(profile, exc)
                except Exception:  # noqa: BLE001
                    pass
            continue
    if require_tools and not tools_used and server_tools and errors:
        raise _ai_error(
            f"Ningún perfil de la cadena '{task}' puede usar {', '.join(server_tools)}. "
            f"Activa «Búsqueda web» en un perfil local Unsloth (Admin → IA / APIs). Detalle: {errors[-1]}"
        )
    raise _ai_error(
        f"Toda la cadena '{task}' falló. Último error: {errors[-1] if errors else 'sin eslabones'}"
        + (f" (intentos: {len(errors)})" if len(errors) > 1 else "")
    )


def _needs_pipeline(profiles: list[Any], system: str, user: str, *, think: bool, cap: int) -> bool:
    for profile in profiles[:1]:
        cfg = build_provider_cfg(profile, think=think, max_tokens=min(cap, int(profile.max_tokens or 2048)))
        window = profile_window_tokens(profile, cfg)
        if window <= 0:
            # Ventana desconocida (modelo local sin /props): usar el valor conservador
            # del chunker para decidir si hace falta map-reduce.
            from ai.chunker import effective_window

            window = effective_window(0)
        prompt = estimate_tokens(system) + estimate_tokens(user)
        budget = max(64, window - 64) - max(256, int(window * 0.40))
        return prompt > budget
    return False


def _run_text_pipeline(
    profiles: list[Any], task: str, *, system: str, parts: list[str], part_header: str | None,
    temperature: float, think: bool, session: Any, on_progress: Any, should_stop: Any,
    reduce_group: int = 4, part_max_tokens: int = 700, reduce_max_tokens: int = 1200,
    progress_cb: Any = None,
) -> dict[str, Any]:
    """Map-reduce de texto para contextos que no caben en la ventana del modelo."""
    from ai import chunker

    total_parts = len(parts)
    partials: list[str] = []
    warnings: list[str] = []
    failed = 0
    splits = 0
    calls = 0
    header_tpl = part_header or "Parte {i}/{n} del contexto."

    def emit(done: int, total: int, phase: str) -> None:
        for cb in (progress_cb, on_progress):
            if cb is not None:
                try:
                    cb(done, total, phase)
                except Exception:  # noqa: BLE001
                    pass

    def map_part(part_text: str, idx: int, sub: str = "") -> str:
        nonlocal calls
        header = header_tpl.format(i=idx, n=total_parts, total=total_parts,
                                   parte_num=idx, parte_total=total_parts)
        if sub:
            header = f"{header} (parte {sub})"
        res = _call_chain_once(
            profiles, task, system, f"{header}\n\n{part_text}", temperature=temperature, think=think,
            mode="text", validators=None, session=session, max_tokens_cap=part_max_tokens,
        )
        calls += 1
        return str(res["text"])

    for idx, part in enumerate(parts, start=1):
        if should_stop is not None and should_stop():
            raise _ai_error("Trabajo de IA cancelado.")
        try:
            partials.append(map_part(part, idx))
        except Exception as exc:  # noqa: BLE001 - una parte fallida no para el pipeline
            halves = chunker.split_text_half(part) if is_timeout_or_context_error(exc) else []
            if halves:
                # Reintento único partiendo la parte en dos (timeout / fin de contexto).
                splits += 1
                warnings.append(f"Parte {idx}/{total_parts} falló ({exc}); se reintenta partida en 2")
                sub_ok = 0
                for label, sub_text in zip(("a", "b"), halves):
                    if should_stop is not None and should_stop():
                        raise _ai_error("Trabajo de IA cancelado.")
                    try:
                        partials.append(map_part(sub_text, idx, sub=label))
                        sub_ok += 1
                    except Exception as exc2:  # noqa: BLE001
                        warnings.append(f"Parte {idx}{label} falló: {exc2}")
                if not sub_ok:
                    failed += 1
            else:
                failed += 1
                warnings.append(f"Parte {idx}/{total_parts} falló: {exc}")
        emit(idx, total_parts, "partes")

    if not partials:
        raise _ai_error("Ninguna parte del contexto se pudo analizar: " + (warnings[-1] if warnings else "sin detalle"))

    reduce_system = (
        system.rstrip() + "\n\nRecibirás respuestas parciales de varias partes del mismo contexto. "
        "Fusiónalas en UNA respuesta final coherente y completa, sin mencionar las partes ni repetir."
    )
    group = max(2, int(reduce_group))
    level = 0
    while len(partials) > 1:
        level += 1
        merged: list[str] = []
        for start in range(0, len(partials), group):
            chunk = partials[start:start + group]
            if should_stop is not None and should_stop():
                raise _ai_error("Trabajo de IA cancelado.")
            user_text = "PARCIALES:\n\n" + "\n\n---\n\n".join(chunk)
            try:
                res = _call_chain_once(
                    profiles, task, reduce_system, user_text, temperature=temperature, think=think,
                    mode="text", validators=None, session=session, max_tokens_cap=reduce_max_tokens,
                )
                merged.append(str(res["text"]))
                calls += 1
            except Exception as exc:  # noqa: BLE001 - fusión local de emergencia
                warnings.append(f"Fusión nivel {level} falló ({exc}); se concatenan {len(chunk)} parciales")
                merged.append("\n\n".join(chunk))
            emit(min(len(partials), start + group), len(partials), "fusión")
        partials = merged
    return {
        "text": partials[0],
        "pipeline": {"used": True, "parts": total_parts, "failed": failed, "splits": splits,
                     "calls": calls, "warnings": warnings},
        "clipped": False, "notice": "",
    }


def execute_task(
    task: str,
    system: str,
    user: str,
    *,
    session: Any = None,
    validators: dict[str, type] | None = None,
    mode: str = "json",
    think: bool | None = None,
    parts: list[str] | None = None,
    part_header: str | None = None,
    temperature: float | None = None,
    on_progress: Any = None,
    progress_cb: Any = None,
    should_stop: Any = None,
    max_tokens_cap: int | None = None,
    config: dict[str, Any] | None = None,
    server_tools: list[str] | None = None,
    require_tools: bool = False,
) -> dict[str, Any]:
    """Ejecuta una tarea IA usando la configuración de la BD.

    Devuelve {provider, profile_id, provider_kind, model, clipped, notice,
    prompt_tokens_est, max_tokens, window, validated|text, pipeline?}.
    """
    from app.db import get_sqlite_session

    if mode == "json" and (validators is None or task not in validators):
        raise _ai_error(f"Sin esquema de validación para la tarea: {task}")
    own_session = session is None
    session = session or get_sqlite_session()
    owner = f"pid-{os.getpid()}-t{threading.get_ident()}"
    try:
        tcfg = task_config(session, task)
        profiles = tcfg["profiles"]
        if not profiles:
            raise _ai_error("No hay perfiles de IA configurados (Admin → IA / APIs).")
        temperature = float(tcfg["temperature"] if temperature is None else temperature)
        think_flag = bool(tcfg["think"] if think is None else think)
        with llm_lock(session, owner, task):
            if mode == "text" and parts and len(parts) > 1 and _needs_pipeline(
                profiles, system, user, think=think_flag,
                cap=min(int(profiles[0].max_tokens or 2048), int(max_tokens_cap or 2048)),
            ):
                pipe = _run_text_pipeline(
                    profiles, task, system=system, parts=parts, part_header=part_header,
                    temperature=temperature, think=think_flag, session=session,
                    on_progress=on_progress, progress_cb=progress_cb, should_stop=should_stop,
                )
                first = profiles[0]
                return {
                    "provider": first.name, "profile_id": first.id, "provider_kind": first.provider,
                    "model": first.model, "text": pipe["text"], "clipped": False, "notice": "",
                    "prompt_tokens_est": 0, "max_tokens": 0, "window": profile_window_tokens(first),
                    "pipeline": pipe["pipeline"],
                }
            result = _call_chain_once(
                profiles, task, system, user, temperature=temperature, think=think_flag,
                mode=mode, validators=validators, session=session, max_tokens_cap=max_tokens_cap,
                server_tools=server_tools, require_tools=require_tools,
            )
            result.setdefault("pipeline", {"used": False})
            return result
    finally:
        if own_session:
            try:
                session.close()
            except Exception:  # noqa: BLE001
                pass


# --------------------------------------------------------------------------- utilidades GUI


def probe_profile(profile: Any) -> dict[str, Any]:
    cfg = build_provider_cfg(profile, think=False, max_tokens=16)
    cfg["context_tokens"] = 0
    return probe_provider(cfg)


def list_models_for_profile(profile: Any) -> dict[str, Any]:
    cfg = build_provider_cfg(profile, think=False)
    return list_provider_models(cfg)


def detect_context_for_profile(profile: Any) -> int:
    cfg = build_provider_cfg(profile, think=False)
    cfg["context_tokens"] = 0
    return detect_provider_context(cfg, timeout=4.0)


def test_profile_extraction(profile: Any) -> dict[str, Any]:
    """Prueba rápida de extracción JSON con un trozo sintético (sin tocar campañas).

    Devuelve {ok, profile, model, ms, indicators, prompt_tokens_est, max_tokens, detail, response_preview}.
    """
    from ai import router as ai_router
    from ai.schemas import ChunkExtraction

    cap = min(int(profile.max_tokens or 2048), 512)
    cfg = build_provider_cfg(profile, think=False, max_tokens=cap)
    window = profile_window_tokens(profile, cfg)
    sample = {
        "kind": "events",
        "meta": {"campaign_id": "test-json", "zone": "example.test", "events_total": 1,
                 "sample_strategy": "prueba sintética"},
        "events": [{
            "datetime": "2026-12-29T10:00:00+00:00", "ip": "203.0.113.10", "asn": 64500,
            "asn_name": "EXAMPLE", "country": "NL", "path": "/wp-config.php.bak",
            "user_agent": "Mozilla/5.0 (X11; Linux x86_64)", "action": "block", "rule_id": "test",
        }],
    }
    user = json.dumps(sample, ensure_ascii=False)
    fit = window_fit(ai_router.EXTRACT_SYSTEM_PROMPT, user, cap, window)
    cfg["max_tokens"] = fit["max_tokens"]
    t0 = time.monotonic()
    try:
        provider = AiProvider(profile.name, cfg)
        raw = provider.chat(fit["system"], fit["user"], profile.model, 0.1, json_mode=True)
        ms = int((time.monotonic() - t0) * 1000)
        data = extract_json_block(raw)
        if isinstance(data, list):
            data = {"indicators": data}
        if not isinstance(data, dict):
            raise ValueError("el JSON de la respuesta no es un objeto")
        validated = ChunkExtraction.model_validate(data)
        return {
            "ok": True, "profile": profile.name, "model": profile.model, "ms": ms,
            "indicators": len(validated.indicators),
            "prompt_tokens_est": fit["prompt_tokens"], "max_tokens": fit["max_tokens"],
            "detail": f"JSON válido en {ms} ms · {len(validated.indicators)} indicadores extraídos",
            "response_preview": raw[:300],
        }
    except Exception as exc:  # noqa: BLE001
        ms = int((time.monotonic() - t0) * 1000)
        return {
            "ok": False, "profile": profile.name, "model": profile.model, "ms": ms,
            "indicators": 0, "prompt_tokens_est": fit["prompt_tokens"], "max_tokens": fit["max_tokens"],
            "detail": f"{type(exc).__name__}: {exc}",
            "response_preview": "",
        }
