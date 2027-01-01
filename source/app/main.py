"""Aplicación FastAPI de la consola SIEM-LXC.

Arranque: `uvicorn app.main:app --host 0.0.0.0 --port 8000` (desde la raíz del
proyecto, con APP_SECRET_KEY en el entorno o en `.env`).
"""
from __future__ import annotations

import logging
import os
import time
import traceback
from contextlib import asynccontextmanager
from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.gzip import GZipMiddleware

from app import access_logs
from app.migrations import ensure_schema
from app.routers import ai_admin, ai_api, events_api, ingest_admin, logs_admin, settings_admin, views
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

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
MIN_SECRET_LENGTH = 16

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
    if len(secret) < MIN_SECRET_LENGTH:
        raise RuntimeError(f"APP_SECRET_KEY demasiado corta (mínimo {MIN_SECRET_LENGTH} caracteres; usa `openssl rand -hex 32`)")
    return secret


def _same_origin(request: Request) -> bool:
    """Comprobación CSRF para peticiones que modifican estado.

    Si el navegador envía Origin, debe coincidir con el Host de la petición
    (o ser 'null' -> se rechaza). Si envía Sec-Fetch-Site=cross-site -> se
    rechaza. Las herramientas sin cabeceras (curl, tests, CLI) no se bloquean:
    la cookie de sesión ya es SameSite=Lax y no viaja en POST cross-site.
    """
    origin = request.headers.get("origin")
    if origin is not None:
        if origin.strip().lower() == "null":
            return False
        parsed = urlparse(origin.strip())
        host = (request.headers.get("host") or "").strip().lower()
        if not host or (parsed.netloc or "").lower() != host:
            return False
    if (request.headers.get("sec-fetch-site") or "").strip().lower() == "cross-site":
        return False
    return True


def create_app(*, secret_key: str | None = None, init_database: bool = True) -> FastAPI:
    """Crea la app FastAPI. `init_database=False` evita tocar SQLite al arrancar (tests)."""
    load_env()
    _resolve_secret(secret_key)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if init_database:
            ensure_schema()
            try:
                access_logs.prune_old_logs()
            except Exception:  # noqa: BLE001 - la poda de logs nunca impide arrancar
                logger.warning("no se pudieron podar los logs antiguos", exc_info=False)
        yield

    app = FastAPI(title="SIEM-LXC", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    app.include_router(views.router)
    app.include_router(ai_admin.router)
    app.include_router(settings_admin.router)
    app.include_router(ingest_admin.router)
    app.include_router(logs_admin.router)
    app.include_router(events_api.router, prefix="/api")
    app.include_router(ai_api.router, prefix="/api")
    # Compresión gzip de respuestas (HTML/CSS/JS/ECharts; mínimo 500 bytes). Sin dependencias nuevas.
    app.add_middleware(GZipMiddleware, minimum_size=500)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        t0 = time.perf_counter()
        exception_recorded = False
        path = request.url.path
        if request.method not in SAFE_METHODS and not _same_origin(request):
            detail = "Origen no permitido (protección CSRF)"
            if path.startswith("/api/"):
                response = JSONResponse({"detail": detail}, status_code=403)
            else:
                response = Response(detail, status_code=403, media_type="text/plain; charset=utf-8")
        else:
            try:
                response = await call_next(request)
            except Exception as exc:  # noqa: BLE001 - excepción no controlada -> 500 + app_error
                tb = traceback.format_exc()
                logger.exception("Error no controlado en %s %s", request.method, path)
                await run_in_threadpool(
                    access_logs.record_app_error, request,
                    status_code=500, message=f"{type(exc).__name__}: {exc}", traceback_text=tb,
                )
                await run_in_threadpool(
                    access_logs.record_access, request, status_code=500,
                    duration_ms=int((time.perf_counter() - t0) * 1000),
                )
                exception_recorded = True
                if path.startswith("/api/"):
                    response = JSONResponse({"detail": "Error interno"}, status_code=500)
                else:
                    try:
                        response = render(
                            request, "error.html",
                            {"status_code": 500, "title": ERROR_TITLES[500], "detail": "",
                             "user": None, "request": request},
                            status_code=500,
                        )
                    except Exception:  # noqa: BLE001
                        response = Response("Error interno", status_code=500,
                                            media_type="text/plain; charset=utf-8")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault("Content-Security-Policy", CSP)
        if not path.startswith("/static"):
            response.headers.setdefault("Cache-Control", "no-store")
        if not exception_recorded and access_logs.should_log_request(path):
            duration_ms = int((time.perf_counter() - t0) * 1000)
            try:
                await run_in_threadpool(
                    access_logs.record_access, request,
                    status_code=response.status_code, duration_ms=duration_ms,
                )
                if response.status_code >= 500:
                    await run_in_threadpool(
                        access_logs.record_app_error, request,
                        status_code=response.status_code,
                        message=f"Respuesta HTTP {response.status_code} en {request.method} {path}",
                    )
            except Exception:  # noqa: BLE001 - el log nunca rompe la respuesta
                pass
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
