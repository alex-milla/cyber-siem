"""Autenticación: contraseñas (bcrypt), sesiones firmadas y roles.

La sesión es una cookie firmada con `APP_SECRET_KEY` (itsdangerous) con
caducidad; solo guarda el uid/rol/tenant a modo informativo: el usuario se
relee siempre de SQLite en cada petición.
"""
from __future__ import annotations

import os
from functools import lru_cache
from typing import Callable

from fastapi import Depends, HTTPException, Request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from passlib.context import CryptContext
from sqlmodel import Session, select

from app.deps import get_db
from app.models import User

COOKIE_NAME = "siem_session"
ROLES = ("admin", "analyst", "client")
DEFAULT_SESSION_MAX_AGE = 7 * 24 * 3600

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def session_max_age() -> int:
    raw = (os.environ.get("SESSION_MAX_AGE_SECONDS") or "").strip()
    try:
        return max(60, int(raw)) if raw else DEFAULT_SESSION_MAX_AGE
    except ValueError:
        return DEFAULT_SESSION_MAX_AGE


def _secret() -> str:
    secret = (os.environ.get("APP_SECRET_KEY") or "").strip()
    if not secret or secret == "change_me":
        raise RuntimeError("APP_SECRET_KEY no configurado (revisa .env)")
    return secret


@lru_cache(maxsize=8)
def _serializer(secret: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(secret, salt="siem-session")


def _get_serializer() -> URLSafeTimedSerializer:
    return _serializer(_secret())


def hash_password(password: str) -> str:
    """Hash bcrypt de la contraseña (mínimo 8 caracteres)."""
    if not password or len(password) < 8:
        raise ValueError("La contraseña debe tener al menos 8 caracteres")
    return pwd_context.hash(password)


def verify_password(user: User, password: str) -> bool:
    try:
        return pwd_context.verify(password, user.password_hash)
    except (ValueError, TypeError):
        return False


def create_session(user: User) -> str:
    """Token firmado y con marca de tiempo para la cookie de sesión."""
    return _get_serializer().dumps({
        "uid": user.id,
        "role": user.role,
        "tenant_id": user.tenant_id,
    })


def _unauthenticated(request: Request) -> HTTPException:
    """No autenticado: API -> 401 JSON; HTMX -> HX-Redirect; navegador -> 303 a /login."""
    if request.url.path.startswith("/api/"):
        return HTTPException(status_code=401, detail="Sesión no válida o caducada")
    if request.headers.get("HX-Request"):
        return HTTPException(status_code=401, headers={"HX-Redirect": "/login"})
    return HTTPException(status_code=303, headers={"Location": "/login"})


def _decode_user(request: Request, session: Session) -> User | None:
    token = request.cookies.get(COOKIE_NAME, "")
    if not token:
        return None
    try:
        data = _get_serializer().loads(token, max_age=session_max_age())
    except (BadSignature, SignatureExpired):
        return None
    uid = data.get("uid") if isinstance(data, dict) else None
    if uid is None:
        return None
    return session.get(User, uid)


def _remember_request_user(request: Request, user: User) -> None:
    """Guarda el usuario en request.state para el log de accesos (best-effort)."""
    if user is None:
        return
    try:
        request.state.user_id = user.id
        request.state.username = user.username
        request.state.role = user.role
    except Exception:  # noqa: BLE001
        pass


def optional_user(request: Request, session: Session) -> User | None:
    """Usuario de la sesión o None (para /login)."""
    try:
        user = _decode_user(request, session)
    except RuntimeError:
        return None
    if user is not None:
        _remember_request_user(request, user)
    return user


def current_user(request: Request, session: Session = Depends(get_db)) -> User:
    """Usuario autenticado o redirección/401 (dependencia de FastAPI)."""
    user = _decode_user(request, session)
    if user is None:
        raise _unauthenticated(request)
    _remember_request_user(request, user)
    return user


def require_role(*roles: str) -> Callable[..., User]:
    """Dependencia que exige uno de los roles indicados."""
    def dependency(user: User = Depends(current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(status_code=403, detail="Rol insuficiente")
        return user
    return dependency
