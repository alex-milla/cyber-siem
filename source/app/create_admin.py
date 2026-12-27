"""CLI para crear (o actualizar contraseña/rol/tenant de) un usuario de la consola.

Uso:
    python -m app.create_admin [--username admin] [--role admin|analyst|client] [--tenant NOMBRE]
    python -m app.create_admin --username admin --password-stdin   # contraseña por stdin (instalador)
    python -m app.create_admin --check-admin                       # exit 0 si ya hay algún admin

La contraseña se pide por consola (getpass, dos veces) o se lee de stdin con
--password-stdin; nunca se pasa por argv. Si el usuario ya existe se actualizan
su contraseña, rol y tenant.
"""
from __future__ import annotations

import argparse
import getpass
import re
import sys
from pathlib import Path

if __package__ in (None, ""):
    # Permite ejecutarlo como `python app/create_admin.py` desde la raíz del proyecto.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlmodel import select  # noqa: E402

from app.auth import ROLES, hash_password  # noqa: E402
from app.db import get_sqlite_session  # noqa: E402
from app.migrations import ensure_schema  # noqa: E402
from app.models import Tenant, User  # noqa: E402
from config_loader import load_env  # noqa: E402

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,50}$")


def admin_exists() -> bool:
    """True si ya hay al menos un usuario con rol admin (crea las tablas si faltan)."""
    ensure_schema()
    with get_sqlite_session() as session:
        return session.exec(select(User).where(User.role == "admin")).first() is not None


def upsert_user(
    session,
    username: str,
    password: str,
    role: str = "admin",
    tenant_name: str | None = None,
) -> tuple[User, bool]:
    """Crea o actualiza el usuario. Devuelve (usuario, creado). Lanza ValueError si algo no cuadra."""
    username = (username or "").strip()
    role = (role or "").strip().lower()
    if not USERNAME_RE.match(username):
        raise ValueError("Nombre de usuario no válido (3-50 caracteres: letras, números, . _ -)")
    if role not in ROLES:
        raise ValueError(f"Rol no válido: {role!r} (usa {', '.join(ROLES)})")
    if not password or len(password) < 8:
        raise ValueError("La contraseña debe tener al menos 8 caracteres")
    if len(password.encode("utf-8")) > 72:
        raise ValueError("La contraseña no puede superar 72 bytes (límite de bcrypt)")

    tenant: Tenant | None = None
    if role != "admin":
        name = (tenant_name or "").strip()
        if not name:
            raise ValueError(f"El rol {role} necesita --tenant (nombre de un tenant existente)")
        tenant = session.exec(select(Tenant).where(Tenant.name == name)).first()
        if tenant is None:
            available = [t.name for t in session.exec(select(Tenant).order_by(Tenant.name)).all()]
            raise ValueError(
                f"El tenant {name!r} no existe. Disponibles: {', '.join(available) or '(ninguno; ejecuta antes el poller)'}"
            )

    password_hash = hash_password(password)
    user = session.exec(select(User).where(User.username == username)).first()
    created = user is None
    if user is None:
        user = User(
            username=username,
            password_hash=password_hash,
            role=role,
            tenant_id=tenant.id if tenant is not None else None,
        )
    else:
        user.password_hash = password_hash
        user.role = role
        user.tenant_id = tenant.id if tenant is not None else None
    session.add(user)
    session.commit()
    session.refresh(user)
    return user, created


def main(argv: list[str] | None = None) -> int:
    load_env()
    parser = argparse.ArgumentParser(description="Crea o actualiza un usuario de la consola SIEM-LXC")
    parser.add_argument("--username", default="admin", help="Nombre de usuario (por defecto: admin)")
    parser.add_argument("--role", choices=ROLES, default="admin", help="Rol (por defecto: admin)")
    parser.add_argument("--tenant", default=None, help="Nombre del tenant (obligatorio para analyst/client)")
    parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="Lee la contraseña de una línea de stdin (para el instalador; sin confirmación)",
    )
    parser.add_argument(
        "--check-admin",
        action="store_true",
        help="No crea nada: sale con 0 si ya existe algún usuario admin y con 1 si no",
    )
    args = parser.parse_args(argv)

    try:
        if args.check_admin:
            return 0 if admin_exists() else 1
        ensure_schema()
        with get_sqlite_session() as session:
            if args.password_stdin:
                password = sys.stdin.readline().rstrip("\r\n")
            else:
                password = getpass.getpass("Contraseña: ")
                confirm = getpass.getpass("Repite la contraseña: ")
                if password != confirm:
                    print("ERROR: las contraseñas no coinciden.", file=sys.stderr)
                    return 1
            user, created = upsert_user(session, args.username, password, args.role, args.tenant)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        print("\nCancelado.", file=sys.stderr)
        return 1

    action = "creado" if created else "actualizado"
    suffix = f", tenant {args.tenant}" if args.tenant and user.tenant_id else ""
    print(f"Usuario {action}: {user.username} (rol {user.role}{suffix})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
