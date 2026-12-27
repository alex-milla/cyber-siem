"""Aplicación FastAPI de la consola SIEM-LXC.

Arranque: `uvicorn app.main:app --host 0.0.0.0 --port 8000` (desde la raíz del
proyecto, con APP_SECRET_KEY en el entorno o en `.env`).
"""
from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.migrations import ensure_schema
from app.routers import ai_api, events_api, views
from app.templating import STATIC_DIR, render
from config_loader import load_env

logger = logging.getLogger("siem.web")

CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-eval'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

ERROR_TITLES = {
    400: "Solicitud no válida",
    401: "No autenticado",
    403: "Acceso denegado",
    404: "Página no encontrada",
    405: "Método no permitido",
    500: "Error interno",
}


def _resolve_secret(secret_key: str | None) -> str:
    secret = (secret_key or os.environ.get("APP_SECRET_KEY") or "").strip()
    if not secret or secret == "change_me":
        raise RuntimeError("APP_SECRET_KEY no configurado: define la variable de entorno o .env")
    return secret


def create_app(*, secret_key: str | None = None, init_database: bool = True) -> FastAPI:
    """Crea la app FastAPI. `init_database=False` evita tocar SQLite al arrancar (tests)."""
    load_env()
    _resolve_secret(secret_key)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if init_database:
            ensure_schema()
        yield

    app = FastAPI(title="SIEM-LXC", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    app.include_router(views.router)
    app.include_router(events_api.router, prefix="/api")
    app.include_router(ai_api.router, prefix="/api")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Content-Security-Policy", CSP)
        return response

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException):
        headers = dict(exc.headers or {})
        location = headers.get("Location") or headers.get("location")
        if exc.status_code in (301, 302, 303, 307, 308) and location:
            clean = {k: v for k, v in headers.items() if k.lower() != "location"}
            return RedirectResponse(location, status_code=exc.status_code, headers=clean)
        if "HX-Redirect" in headers:
            return Response(status_code=exc.status_code, headers=headers)
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=headers)
        detail = exc.detail if isinstance(exc.detail, str) and exc.detail not in ("Not Found", "Forbidden") else ""
        return render(
            request,
            "error.html",
            {
                "status_code": exc.status_code,
                "title": ERROR_TITLES.get(exc.status_code, "Error"),
                "detail": detail,
                "user": None,
            },
            status_code=exc.status_code,
        )

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    return app


app = create_app()
