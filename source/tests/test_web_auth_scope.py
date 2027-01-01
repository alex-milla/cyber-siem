"""Tests de autenticación, cookies de sesión, roles y aislamiento por tenant."""
from __future__ import annotations

import pytest

from tests.web_fakes import PASSWORD, build_web_env, kpis


@pytest.fixture
def env(tmp_path, monkeypatch):
    return build_web_env(tmp_path, monkeypatch)


def test_sin_sesion_redirige_a_login_y_api_devuelve_401(env):
    r = env.client.get("/")
    assert r.status_code == 303 and r.headers["location"] == "/login"
    r = env.client.get("/events")
    assert r.status_code == 303 and r.headers["location"] == "/login"
    r = env.client.get("/api/stats/daily")
    assert r.status_code == 401 and r.json()["detail"]
    r = env.client.get("/api/events")
    assert r.status_code == 401
    # Petición HTMX sin sesión: HX-Redirect en lugar de redirección normal
    r = env.client.get("/events", headers={"HX-Request": "true"})
    assert r.status_code == 401 and r.headers.get("HX-Redirect") == "/login"


def test_login_pagina_y_credenciales_incorrectas(env):
    r = env.client.get("/login")
    assert r.status_code == 200
    assert "Iniciar sesión" in r.text and 'name="username"' in r.text

    r = env.client.post("/login", data={"username": "admin", "password": "mala"})
    assert r.status_code == 401
    assert "Usuario o contraseña incorrectos" in r.text

    r = env.client.post("/login", data={"username": "no-existe", "password": PASSWORD})
    assert r.status_code == 401


def test_login_correcto_cookie_flags_y_logout(env):
    r = env.client.post("/login", data={"username": "admin", "password": PASSWORD})
    assert r.status_code == 303 and r.headers["location"] == "/"
    cookie = r.headers.get("set-cookie", "")
    assert "siem_session=" in cookie
    assert "httponly" in cookie.lower()
    assert "samesite=lax" in cookie.lower()
    assert "Path=/" in cookie

    r = env.client.get("/")
    assert r.status_code == 200
    assert "Dashboard" in r.text

    # Con sesión, /login redirige al dashboard
    r = env.client.get("/login")
    assert r.status_code == 303 and r.headers["location"] == "/"

    r = env.client.post("/logout")
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert env.client.get("/").status_code == 303


def test_login_next_solo_permite_rutas_locales(env):
    r = env.client.post("/login", data={"username": "admin", "password": PASSWORD, "next": "/events?ip=1.1.1.1"})
    assert r.status_code == 303 and r.headers["location"] == "/events?ip=1.1.1.1"

    for bad in ("//evil.example", "https://evil.example/", "/\\evil.example", "javascript:alert(1)"):
        r = env.client.post("/login", data={"username": "admin", "password": PASSWORD, "next": bad})
        assert r.status_code == 303 and r.headers["location"] == "/", bad


def test_cookie_manipulada_no_autentica(env):
    env.client.cookies.set("siem_session", "token-falso")
    r = env.client.get("/")
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_dashboard_scope_admin_analyst_client(env):
    env.login("admin")
    r = env.client.get("/")
    assert r.status_code == 200
    values = kpis(r.text)
    assert values["Peticiones hoy"] == "1.250"  # 1000 + 200 + 50
    assert values["Bloqueos hoy"] == "26"  # 20 + 5 + 1
    assert values["Eventos firewall hoy"] == "60"  # 50 + 8 + 2
    assert values["IPs en eventos firewall hoy"] == "18"  # 12 + 4 + 2
    assert values["Campañas activas"] == "2"  # net (new) + cli (new)
    assert "cliente-x" in r.text and "alex-proyectos" in r.text

    env.login("analyst")
    r = env.client.get("/")
    assert r.status_code == 200
    values = kpis(r.text)
    assert values["Peticiones hoy"] == "1.200"  # solo zone-net + zone-aie
    assert values["Bloqueos hoy"] == "25"
    assert values["Eventos firewall hoy"] == "58"
    assert values["IPs en eventos firewall hoy"] == "16"  # 12 + 4
    assert values["Campañas activas"] == "1"  # solo net (new); aie está confirmada
    assert "cliente-x" not in r.text and "client.example" not in r.text
    assert env.campaigns["net"] in r.text
    assert env.campaigns["cli"] not in r.text

    env.login("client")
    r = env.client.get("/")
    assert r.status_code == 200
    values = kpis(r.text)
    assert values["Peticiones hoy"] == "50"
    assert values["IPs en eventos firewall hoy"] == "2"
    assert values["Campañas activas"] == "1"
    assert "alexmilla.net" not in r.text
    assert env.campaigns["cli"] in r.text
    assert env.campaigns["net"] not in r.text


def test_parametros_tenant_y_zone_se_ignoran_si_no_son_del_usuario(env):
    env.login("analyst")
    r = env.client.get(f"/?tenant={env.tenant_b}&zone={env.zones['cli']}")
    assert r.status_code == 200
    assert "client.example" not in r.text
    assert kpis(r.text)["Peticiones hoy"] == "1.200"  # sigue viendo solo su tenant

    # El analista puede filtrar por una de SUS zonas
    r = env.client.get(f"/?zone={env.zones['aie']}")
    assert r.status_code == 200
    values = kpis(r.text)
    assert values["Peticiones hoy"] == "200"
    assert values["IPs en eventos firewall hoy"] == "4"

    r = env.client.get("/api/stats/daily?days=1")
    assert r.status_code == 200
    data = r.json()
    assert data["totals"]["requests"] == 1200
    zones_param = env.ch.queries[-1][1]["zones"]
    assert set(zones_param) == {env.zones["net"], env.zones["aie"]}

    # Aunque pida otro tenant/zone, la API usa su ámbito
    r = env.client.get(f"/api/stats/daily?days=1&tenant={env.tenant_b}&zone={env.zones['cli']}")
    assert r.status_code == 200
    assert r.json()["totals"]["requests"] == 1200
    assert set(env.ch.queries[-1][1]["zones"]) == {env.zones["net"], env.zones["aie"]}


def test_admin_puede_filtrar_por_tenant_y_zone(env):
    env.login("admin")
    r = env.client.get(f"/?tenant={env.tenant_b}")
    assert r.status_code == 200
    assert kpis(r.text)["Peticiones hoy"] == "50"
    r = env.client.get(f"/?zone={env.zones['aie']}")
    assert r.status_code == 200
    assert kpis(r.text)["Peticiones hoy"] == "200"
    r = env.client.get(f"/api/stats/daily?days=1&zone={env.zones['aie']}")
    assert r.json()["totals"]["requests"] == 200


def test_control_de_roles(env):
    env.login("client")
    assert env.client.get("/iocs").status_code == 403
    assert env.client.post("/iocs", data={"type": "ip", "value": "1.2.3.4", "source": "manual"}).status_code == 403
    assert env.client.get("/admin/users").status_code == 403
    assert env.client.get("/events").status_code == 200
    assert env.client.get("/campaigns").status_code == 200

    env.login("analyst")
    assert env.client.get("/iocs").status_code == 200
    assert env.client.get("/admin/users").status_code == 403
    assert env.client.post("/admin/users", data={"username": "x", "password": "12345678", "role": "admin"}).status_code == 403

    env.login("admin")
    assert env.client.get("/admin/users").status_code == 200


def test_errores_html_y_healthz(env):
    r = env.client.get("/no-existe")
    assert r.status_code == 404
    assert "text/html" in r.headers["content-type"]
    assert "Página no encontrada" in r.text
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in r.headers["content-security-policy"]

    r = env.client.get("/healthz")
    assert r.status_code == 200 and r.json() == {"status": "ok"}
