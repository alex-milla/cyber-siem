"""Tests de la consola visual: shell con sidebar, temas claro/oscuro, ligereza y gzip."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from tests.web_fakes import build_web_env

SOURCE_DIR = Path(__file__).resolve().parent.parent


@pytest.fixture
def env(tmp_path, monkeypatch):
    return build_web_env(tmp_path, monkeypatch)


# --------------------------------------------------------------------------- sidebar y roles


def test_sidebar_y_grupos_por_rol(env):
    env.login("admin")
    r = env.client.get("/")
    assert r.status_code == 200
    html = r.text
    assert '<aside class="sidebar" id="sidebar"' in html
    assert 'data-nav-group="monitorizacion" data-collapsible' in html
    assert 'data-nav-group="administracion" data-collapsible' in html
    assert 'id="nav-group-monitorizacion"' in html and 'id="nav-group-administracion"' in html
    assert 'class="nav-group-head"' in html and 'aria-expanded="true"' in html
    # Operación solo tiene IoCs: no es plegable
    assert 'data-nav-group="operacion"' in html and 'data-nav-group="operacion" data-collapsible' not in html
    # Todos los enlaces del admin en la barra lateral
    for href in ("/", "/events", "/campaigns", "/reports", "/consultas", "/iocs",
                 "/admin/users", "/admin/ai", "/admin/settings", "/admin/logs", "/admin/system", "/admin/updates"):
        assert f'href="{href}"' in html
    assert html.count('href="/admin/ai"') == 1  # solo en la navegación, no duplicado en topbar
    # Activo + aria-current en Dashboard
    assert re.search(r'<a href="/" data-label="Dashboard"[^>]*class="active"[^>]*aria-current="page"', html)
    # Controles de shell: botón de plegado, hamburguesa y overlay
    assert 'id="sidebar-collapse"' in html and 'id="sidebar-open"' in html and 'id="sidebar-overlay"' in html
    assert 'id="theme-toggle"' not in html  # el botón de tema usa data-theme-toggle
    assert "data-theme-toggle" in html

    env.login("analyst")
    r = env.client.get("/events")
    assert r.status_code == 200
    html = r.text
    assert 'href="/iocs"' in html and 'href="/admin/users"' not in html and 'href="/admin/ai"' not in html
    assert 'href="/admin/settings"' not in html
    assert 'data-nav-group="administracion"' not in html
    assert re.search(r'<a href="/events" data-label="Eventos"[^>]*class="active"[^>]*aria-current="page"', html)

    env.login("client")
    r = env.client.get("/")
    assert r.status_code == 200
    html = r.text
    assert 'href="/iocs"' not in html and 'href="/admin/users"' not in html
    assert 'data-nav-group="operacion"' not in html and 'data-nav-group="administracion"' not in html
    assert 'href="/consultas"' in html and 'href="/reports"' in html


def test_login_sin_sidebar_y_boton_de_tema(env):
    r = env.client.get("/login")
    assert r.status_code == 200
    html = r.text
    assert 'class="sidebar"' not in html
    assert 'container-narrow' in html
    assert 'auth-tools' in html and "data-theme-toggle" in html
    assert 'data-theme="dark"' in html  # sin cookie: oscuro por defecto


def test_tema_desde_cookie_claro_oscuro(env):
    env.client.cookies.set("siem_theme", "light")
    r = env.client.get("/login")
    assert '<html lang="es" data-theme="light">' in r.text

    env.login("admin")  # limpia las cookies y abre sesión
    env.client.cookies.set("siem_theme", "light")
    r = env.client.get("/")
    assert '<html lang="es" data-theme="light">' in r.text
    assert "theme-to-dark" in r.text and "theme-to-light" in r.text

    env.client.cookies.set("siem_theme", "dark")
    r = env.client.get("/")
    assert '<html lang="es" data-theme="dark">' in r.text

    # Cualquier valor raro cae a oscuro (no se refleja en el atributo)
    env.client.cookies.set("siem_theme", '"><script>alert(1)</script>')
    r = env.client.get("/")
    assert '<html lang="es" data-theme="dark">' in r.text
    assert "<script>alert(1)</script>" not in r.text


# --------------------------------------------------------------------------- ligereza


def test_htmx_solo_en_eventos_y_echarts_solo_en_dashboard(env):
    env.login("admin")
    dash = env.client.get("/").text
    assert "/static/echarts.min.js" in dash and "/static/dashboard.js" in dash
    assert "/static/htmx.min.js" not in dash
    events = env.client.get("/events").text
    assert "/static/htmx.min.js" in events
    assert "/static/echarts.min.js" not in events
    campaigns = env.client.get("/campaigns").text
    assert "/static/htmx.min.js" not in campaigns and "/static/echarts.min.js" not in campaigns


def test_sin_scripts_inline_ni_recursos_externos(env):
    unauthenticated = env.client.get("/login").text
    env.login("admin")
    pages = [unauthenticated] + [
        env.client.get(path).text for path in ("/", "/events", "/campaigns", "/consultas", "/admin/settings")
    ]
    for html in pages:
        # Ningún <script> sin src (sin JS inline; CSP intacta)
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html)
        # Nada cargado desde fuera del origen
        assert not re.search(r'<(?:script|link|img)[^>]+(?:src|href)="(?:https?:)?//', html)
        assert "/static/style.css" in html and "/static/app.js" in html


def test_assets_ligeros_y_contratos_js(env):
    css = (SOURCE_DIR / "app" / "static" / "style.css").read_text(encoding="utf-8")
    app_js = (SOURCE_DIR / "app" / "static" / "app.js").read_text(encoding="utf-8")
    dash_js = (SOURCE_DIR / "app" / "static" / "dashboard.js").read_text(encoding="utf-8")
    base = (SOURCE_DIR / "app" / "templates" / "base.html").read_text(encoding="utf-8")
    # Tema claro/oscuro y sidebar colapsable + grupos plegables
    assert ":root" in css and 'html[data-theme="dark"]' in css
    assert "body.sidebar-collapsed .sidebar" in css
    assert "siem-sidebar-collapsed" in app_js and "siem-nav-groups" in app_js
    assert "siem_theme" in app_js and "siem:theme" in app_js
    assert 'html[data-theme="light"] .theme-to-dark' in css
    # Contratos que usan otras plantillas/JS
    assert 'data-autosubmit' in base and 'action="/logout"' in base
    assert "getPropertyValue" in dash_js and "--chart-1" in css
    # Sin fuentes ni librerías externas en el CSS; htmx solo se referencia en events.html
    assert "fonts.googleapis" not in css and "@import" not in css
    assert "/static/htmx.min.js" not in base
    events = (SOURCE_DIR / "app" / "templates" / "events.html").read_text(encoding="utf-8")
    assert "/static/htmx.min.js" in events
    # Tamaño contenido (sin frameworks; gzip lo reduce aún más)
    assert len(css.encode("utf-8")) < 40_000


# --------------------------------------------------------------------------- gzip


def test_gzip_comprime_html_css_y_js(env):
    headers = {"Accept-Encoding": "gzip"}
    r = env.client.get("/login", headers=headers)
    assert r.status_code == 200
    assert r.headers.get("content-encoding") == "gzip"
    assert "<html" in r.text and "/static/style.css" in r.text

    r = env.client.get("/static/style.css", headers=headers)
    assert r.status_code == 200
    assert r.headers.get("content-encoding") == "gzip"
    assert "sidebar" in r.text

    r = env.client.get("/static/echarts.min.js", headers=headers)
    assert r.status_code == 200
    assert r.headers.get("content-encoding") == "gzip"
    assert "echarts" in r.text[:2000].lower()

    # Las cabeceras de seguridad siguen presentes en respuestas comprimidas
    assert r.headers.get("x-content-type-options") == "nosniff"
    assert "default-src 'self'" in r.headers.get("content-security-policy", "")

    # Respuesta pequeña (< 500 bytes) no se comprime
    r = env.client.get("/healthz", headers=headers)
    assert r.status_code == 200 and r.json() == {"status": "ok"}
    assert r.headers.get("content-encoding") is None
