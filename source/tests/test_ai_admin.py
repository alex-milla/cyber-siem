"""Tests del panel Admin → IA / APIs, cifrado de claves en BD, tareas, acciones de perfiles y jobs."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest
from sqlmodel import Session, select

from ai import registry
from ai.client import ProviderError
from app import updater
from app.models import LlmJob, LlmProfile, LlmTaskConfig
from tests.web_fakes import PASSWORD, build_web_env

PROFILE_FORM = {
    "name": "local", "provider": "custom", "api_url": "http://10.0.0.50:8080", "model": "qwen3-32b",
    "api_key": "sk-super-secreta", "api_key_env": "", "max_tokens": "1024", "context_tokens": "4096", "timeout": "60",
}


@pytest.fixture
def env(tmp_path, monkeypatch):
    return build_web_env(tmp_path, monkeypatch)


def _profile(env, name="local"):
    with Session(env.engine) as s:
        return s.exec(select(LlmProfile).where(LlmProfile.name == name)).one()


def test_pagina_admin_ai_solo_admin(env):
    r = env.client.get("/admin/ai")
    assert r.status_code == 303 and r.headers["location"] == "/login"
    for username in ("analyst", "client"):
        env.login(username)
        assert env.client.get("/admin/ai").status_code == 403
        assert env.client.post("/admin/ai/profiles/save", data=PROFILE_FORM).status_code == 403
        assert env.client.post("/admin/ai/tasks/save", data={}).status_code == 403
    env.login("admin")
    r = env.client.get("/admin/ai")
    assert r.status_code == 200
    assert "IA / APIs" in r.text and "Perfiles de proveedor" in r.text and "Cadenas por tarea" in r.text
    assert 'href="/admin/ai"' in r.text  # enlace en la navegación
    assert "No hay perfiles IA todavía" in r.text
    assert "Trabajos IA recientes" in r.text and "Últimas llamadas IA" in r.text


def test_crear_editar_perfil_clave_cifrada_y_no_expuesta(env):
    env.login("admin")
    r = env.client.post("/admin/ai/profiles/save", data=PROFILE_FORM)
    assert r.status_code == 303 and r.headers["location"] == "/admin/ai?ok=saved"
    p = _profile(env, "local")
    assert p.provider == "custom" and p.api_url == "http://10.0.0.50:8080" and p.model == "qwen3-32b"
    assert p.max_tokens == 1024 and p.context_tokens == 4096 and p.timeout == 60 and p.is_default is True
    assert p.api_key_encrypted and "sk-super-secreta" not in p.api_key_encrypted
    assert registry.profile_api_key(p) == "sk-super-secreta"

    r = env.client.get("/admin/ai?ok=saved")
    assert r.status_code == 200
    assert "Perfil guardado correctamente" in r.text
    assert "sk-super-secreta" not in r.text  # la clave nunca vuelve al navegador
    assert "cifrada en BD" in r.text

    # Editar con clave vacía conserva la guardada; cambia el modelo
    r = env.client.post("/admin/ai/profiles/save", data={**PROFILE_FORM, "id": str(p.id), "name": "local",
                                                         "model": "qwen3-8b", "api_key": ""})
    assert r.status_code == 303
    with Session(env.engine) as s:
        p2 = s.get(LlmProfile, p.id)
        assert p2.model == "qwen3-8b" and registry.profile_api_key(p2) == "sk-super-secreta"

    # Borrar la clave guardada
    r = env.client.post("/admin/ai/profiles/save", data={**PROFILE_FORM, "id": str(p.id), "api_key": "", "remove_key": "1"})
    assert r.status_code == 303
    with Session(env.engine) as s:
        p3 = s.get(LlmProfile, p.id)
        assert p3.api_key_encrypted == "" and registry.profile_api_key(p3) == ""

    # Validaciones
    for data, expected in [
        ({**PROFILE_FORM, "name": "local"}, "Ya existe"),
        ({**PROFILE_FORM, "name": "otro", "provider": "inventado"}, "Proveedor no válido"),
        ({**PROFILE_FORM, "name": "otro", "model": ""}, "modelo es obligatorio"),
        ({**PROFILE_FORM, "name": "otro", "max_tokens": "0"}, "max_tokens"),
        ({**PROFILE_FORM, "name": "otro", "timeout": "1"}, "timeout"),
        ({**PROFILE_FORM, "name": "otro", "context_tokens": "-5"}, "context_tokens"),
    ]:
        r = env.client.post("/admin/ai/profiles/save", data=data)
        assert r.status_code == 400 and expected in r.text, data


def test_predeterminado_y_borrado_con_cadenas(env):
    env.login("admin")
    assert env.client.post("/admin/ai/profiles/save", data={**PROFILE_FORM, "name": "p1", "is_default": "1"}).status_code == 303
    assert env.client.post("/admin/ai/profiles/save", data={**PROFILE_FORM, "name": "p2", "api_key": ""}).status_code == 303
    p1, p2 = _profile(env, "p1"), _profile(env, "p2")
    assert p1.is_default is True and p2.is_default is False
    assert env.client.post(f"/admin/ai/profiles/{p2.id}/default").status_code == 303
    with Session(env.engine) as s:
        assert s.get(LlmProfile, p2.id).is_default is True and s.get(LlmProfile, p1.id).is_default is False

    # p1 no está en ninguna cadena: se borra
    assert env.client.post(f"/admin/ai/profiles/{p1.id}/delete").status_code == 303
    with Session(env.engine) as s:
        assert s.get(LlmProfile, p1.id) is None

    # p3 único de una cadena no se puede borrar; con p2 de apoyo sí (y se quita de la cadena)
    assert env.client.post("/admin/ai/profiles/save", data={**PROFILE_FORM, "name": "p3", "api_key": ""}).status_code == 303
    p3 = _profile(env, "p3")
    with Session(env.engine) as s:
        s.add(LlmTaskConfig(task="consulta_adhoc", chain_json=json.dumps([int(p3.id)]), temperature=0.2, think=False))
        s.commit()
    r = env.client.post(f"/admin/ai/profiles/{p3.id}/delete")
    assert r.status_code == 400 and "se quedaría sin perfiles" in r.text
    with Session(env.engine) as s:
        row = s.get(LlmTaskConfig, "consulta_adhoc")
        row.chain_json = json.dumps([int(p3.id), int(p2.id)])
        s.add(row)
        s.commit()
    assert env.client.post(f"/admin/ai/profiles/{p3.id}/delete").status_code == 303
    with Session(env.engine) as s:
        assert s.get(LlmProfile, p3.id) is None
        row = s.get(LlmTaskConfig, "consulta_adhoc")
        assert json.loads(row.chain_json) == [int(p2.id)]


def test_probar_listar_aplicar_modelo_y_detectar_ventana(env, monkeypatch):
    env.login("admin")
    env.client.post("/admin/ai/profiles/save", data={**PROFILE_FORM, "context_tokens": "0"})
    p = _profile(env, "local")

    monkeypatch.setattr(registry, "probe_profile", lambda profile: {"ok": True, "model": "qwen3-32b", "ms": 42,
                                                                      "detail": "Conexión correcta con qwen3-32b (42 ms)"})
    r = env.client.post(f"/admin/ai/profiles/{p.id}/test")
    assert r.status_code == 200 and "Prueba de conexión · local" in r.text and "Conexión correcta con qwen3-32b" in r.text

    def failing_probe(profile):
        raise ProviderError("HTTP 401 de local: API key inválida o sin permisos (401): bad key")

    monkeypatch.setattr(registry, "probe_profile", failing_probe)
    r = env.client.post(f"/admin/ai/profiles/{p.id}/test")
    assert r.status_code == 200 and "API key inválida" in r.text

    monkeypatch.setattr(registry, "list_models_for_profile", lambda profile: {
        "models": [{"id": "embed-x", "context": 0}, {"id": "chat-x", "context": 8192}],
        "suggested": "chat-x", "context": 8192, "endpoint": "http://10.0.0.50:8080/v1/models",
    })
    r = env.client.post(f"/admin/ai/profiles/{p.id}/models")
    assert r.status_code == 200
    assert "Modelos disponibles (2)" in r.text and "chat-x" in r.text and "embed-x" in r.text
    assert f'/admin/ai/profiles/{p.id}/apply-model' in r.text

    r = env.client.post(f"/admin/ai/profiles/{p.id}/apply-model", data={"model": "chat-x", "context": "8192"})
    assert r.status_code == 303 and r.headers["location"] == "/admin/ai?ok=model"
    with Session(env.engine) as s:
        updated = s.get(LlmProfile, p.id)
        assert updated.model == "chat-x" and updated.context_tokens == 8192

    monkeypatch.setattr(registry, "detect_context_for_profile", lambda profile: 16384)
    r = env.client.post(f"/admin/ai/profiles/{p.id}/detect")
    assert r.status_code == 303 and r.headers["location"] == "/admin/ai?ok=context"
    with Session(env.engine) as s:
        assert s.get(LlmProfile, p.id).context_tokens == 16384

    monkeypatch.setattr(registry, "detect_context_for_profile", lambda profile: 0)
    r = env.client.post(f"/admin/ai/profiles/{p.id}/detect")
    assert r.status_code == 200 and "No se pudo detectar la ventana" in r.text


def test_guardar_tareas_orden_temperatura_y_think(env):
    env.login("admin")
    env.client.post("/admin/ai/profiles/save", data={**PROFILE_FORM, "name": "p1", "api_key": ""})
    env.client.post("/admin/ai/profiles/save", data={**PROFILE_FORM, "name": "p2", "api_key": ""})
    p1, p2 = _profile(env, "p1"), _profile(env, "p2")

    data = {
        "order_analisis_profundo_" + str(p2.id): "1", "order_analisis_profundo_" + str(p1.id): "2",
        "temp_analisis_profundo": "0.25", "think_analisis_profundo": "1",
        "order_triage_diario_" + str(p1.id): "1", "temp_triage_diario": "0.1",
        "order_resumen_informe_" + str(p2.id): "1", "temp_resumen_informe": "0.3",
        "order_consulta_adhoc_" + str(p1.id): "1", "temp_consulta_adhoc": "0.2",
    }
    r = env.client.post("/admin/ai/tasks/save", data=data)
    assert r.status_code == 303 and r.headers["location"] == "/admin/ai?ok=tasks"
    with Session(env.engine) as s:
        row = s.get(LlmTaskConfig, "analisis_profundo")
        assert json.loads(row.chain_json) == [int(p2.id), int(p1.id)]
        assert row.temperature == 0.25 and row.think is True
        triage = s.get(LlmTaskConfig, "triage_diario")
        assert json.loads(triage.chain_json) == [int(p1.id)] and triage.think is False
        assert s.get(LlmTaskConfig, "resumen_informe").temperature == 0.3
        assert s.get(LlmTaskConfig, "consulta_adhoc").temperature == 0.2

    # Cadena vacía en una tarea -> 400 y no guarda nada parcialmente
    bad = {k: v for k, v in data.items() if not k.startswith(("order_consulta_adhoc_", "temp_consulta_adhoc"))}
    bad["order_consulta_adhoc_" + str(p1.id)] = ""  # sin perfil
    r = env.client.post("/admin/ai/tasks/save", data=bad)
    assert r.status_code == 400 and "consulta_adhoc" in r.text and "al menos un perfil" in r.text

    bad_temp = dict(data)
    bad_temp["temp_triage_diario"] = "mucho"
    r = env.client.post("/admin/ai/tasks/save", data=bad_temp)
    assert r.status_code == 400 and "Temperatura no válida" in r.text

    r = env.client.get("/admin/ai?ok=tasks")
    assert r.status_code == 200 and "Tareas IA guardadas" in r.text
    assert "1. <span class=\"mono\">p2</span> → 2. <span class=\"mono\">p1</span>" in r.text


def test_cancelar_job_encolado_y_aislamiento(env):
    now = datetime.now(timezone.utc)
    with Session(env.engine) as s:
        job = LlmJob(kind="ask", status="queued", phase="queued", target="ask", params_json="{}",
                     requested_by=env.users["analyst"], requested_username="analyst", created_at=now)
        s.add(job)
        s.commit()
        s.refresh(job)
        job_id = job.id

    env.login("client")
    assert env.client.get(f"/api/ai/jobs/{job_id}").status_code == 404
    assert env.client.post(f"/api/ai/jobs/{job_id}/cancel").status_code == 404

    env.login("analyst")
    r = env.client.post(f"/api/ai/jobs/{job_id}/cancel")
    assert r.status_code == 200 and r.json() == {"id": job_id, "status": "cancelled", "cancelled": True}
    r = env.client.get(f"/api/ai/jobs/{job_id}")
    assert r.json()["status"] == "cancelled" and r.json()["result"] is None
    # Cancelar uno ya terminado no cambia nada
    assert env.client.post(f"/api/ai/jobs/{job_id}/cancel").json()["cancelled"] is False


def test_swap_preserva_ai_yaml_y_reglas_existentes(tmp_path):
    base = tmp_path / "base"
    src = tmp_path / "src"
    (base / "config" / "rules").mkdir(parents=True)
    (base / "config" / "config.yaml").write_text("tenancy:\n  default_tenant: mio\n", encoding="utf-8")
    (base / "config" / "ai.yaml").write_text("providers:\n  mio: {}\n", encoding="utf-8")
    (base / "config" / "rules" / "brute-force.yaml").write_text("# regla personalizada\n", encoding="utf-8")
    (base / "app").mkdir()
    (base / "app" / "main.py").write_text("# viejo\n", encoding="utf-8")

    (src / "config" / "rules").mkdir(parents=True)
    (src / "config" / "config.yaml").write_text("tenancy:\n  default_tenant: nuevo\n", encoding="utf-8")
    (src / "config" / "ai.yaml").write_text("providers:\n  nuevo: {}\n", encoding="utf-8")
    (src / "config" / "rules" / "brute-force.yaml").write_text("# regla de la release\n", encoding="utf-8")
    (src / "config" / "rules" / "nueva-regla.yaml").write_text("# regla nueva\n", encoding="utf-8")
    (src / "app").mkdir()
    (src / "app" / "main.py").write_text("# nuevo\n", encoding="utf-8")

    updater.swap_code(src, base)
    assert (base / "app" / "main.py").read_text(encoding="utf-8") == "# nuevo\n"
    # La configuración del usuario no se pisa; las reglas nuevas sí se añaden
    assert "mio" in (base / "config" / "config.yaml").read_text(encoding="utf-8")
    assert "mio: {}" in (base / "config" / "ai.yaml").read_text(encoding="utf-8")
    assert "regla personalizada" in (base / "config" / "rules" / "brute-force.yaml").read_text(encoding="utf-8")
    assert (base / "config" / "rules" / "nueva-regla.yaml").is_file()
