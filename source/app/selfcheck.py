"""Comprobación de humo de la aplicación (se ejecuta al validar una actualización).

Uso:
    python -m app.selfcheck --db RUTA/selfcheck.db [--json]

Trabaja SIEMPRE sobre la BD SQLite indicada (una copia temporal; nunca la de
producción) y sobre ClickHouse en modo solo lectura (si no responde, las
páginas que dependen de él deben seguir devolviendo 200 con aviso). Recorre las
vistas principales con TestClient como un admin temporal y sale con código 0
solo si todas las comprobaciones pasan.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import warnings
from pathlib import Path
from typing import Any

SELFCHECK_USER = "selfcheck_admin"
SELFCHECK_PASSWORD = "Selfcheck-pass-123"


def run_selfcheck(db_path: Path, *, ch_client: Any = None) -> dict[str, Any]:
    """Ejecuta las comprobaciones y devuelve {"ok": bool, "steps": [...], "ch": bool}."""
    db_path = Path(db_path).resolve()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix="siem-selfcheck-"))
    # Entorno aislado: BD temporal y sin leer el .env de producción.
    os.environ["SQLITE_PATH"] = str(db_path)
    os.environ["APP_SECRET_KEY"] = os.environ.get("APP_SECRET_KEY") or "selfcheck-secret-key"
    os.environ["SIEM_ENV_FILE"] = str(tmp_dir / "no-such.env")
    os.environ["SIEM_SYSINFO_BASE_DIR"] = str(tmp_dir)
    os.environ["SIEM_REPORTS_OUT"] = str(tmp_dir / "reports")

    # Importaciones tardías: dependen del entorno ya ajustado.
    from fastapi.testclient import TestClient
    from sqlmodel import Session

    from app.create_admin import upsert_user
    from app.db import get_clickhouse_client, get_engine
    from app.deps import get_ch, get_db
    from app.main import create_app
    from app.migrations import ensure_schema

    steps: list[dict[str, Any]] = []

    def check(name: str, ok: bool, detail: str = "") -> bool:
        steps.append({"name": name, "ok": bool(ok), "detail": detail})
        return bool(ok)

    try:
        engine = get_engine(db_path)
        applied = ensure_schema(engine)
        with Session(engine) as session:
            upsert_user(session, SELFCHECK_USER, SELFCHECK_PASSWORD, "admin")

        if ch_client is None:
            try:
                ch_client = get_clickhouse_client()
            except Exception:
                ch_client = None

        app = create_app(secret_key="selfcheck-secret-key", init_database=False)

        def override_db():
            with Session(engine) as s:
                yield s

        def override_ch():
            yield ch_client

        app.dependency_overrides[get_db] = override_db
        app.dependency_overrides[get_ch] = override_ch

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            client = TestClient(app, follow_redirects=False)
            r = client.get("/healthz")
            check("GET /healthz", r.status_code == 200 and r.json() == {"status": "ok"}, str(r.status_code))

            r = client.get("/login")
            check("GET /login", r.status_code == 200 and 'name="username"' in r.text, str(r.status_code))

            r = client.post("/login", data={"username": SELFCHECK_USER, "password": SELFCHECK_PASSWORD})
            check("POST /login", r.status_code == 303, str(r.status_code))

            pages = [
                ("GET /", "/"),
                ("GET /events", "/events"),
                ("GET /campaigns", "/campaigns"),
                ("GET /reports", "/reports"),
                ("GET /consultas", "/consultas"),
                ("GET /iocs", "/iocs"),
                ("GET /admin/users", "/admin/users"),
                ("GET /admin/ai", "/admin/ai"),
                ("GET /admin/settings", "/admin/settings"),
                ("GET /admin/ingest", "/admin/ingest"),
                ("GET /admin/logs", "/admin/logs"),
                ("GET /admin/system", "/admin/system"),
                ("GET /admin/updates", "/admin/updates"),
            ]
            for name, url in pages:
                r = client.get(url)
                ok = r.status_code == 200 and "Traceback (most recent call last)" not in r.text
                check(name, ok, str(r.status_code))

            for name, url in [
                ("GET /api/stats/daily", "/api/stats/daily?days=1"),
                ("GET /api/events", "/api/events?page_size=1"),
            ]:
                r = client.get(url)
                check(name, r.status_code in (200, 503), str(r.status_code))

            r = client.get("/static/style.css")
            check("GET /static/style.css", r.status_code == 200 and len(r.content) > 0, str(r.status_code))

            check("migraciones", True, f"aplicadas={applied}")
    except Exception as exc:  # noqa: BLE001 - el selfcheck debe reportar cualquier fallo
        steps.append({"name": "excepción", "ok": False, "detail": f"{type(exc).__name__}: {exc}"})
    finally:
        close = getattr(ch_client, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass

    return {"ok": all(s["ok"] for s in steps) and bool(steps), "steps": steps, "ch": ch_client is not None}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Comprobación de humo de SIEM-LXC")
    parser.add_argument("--db", required=True, help="Ruta de una copia temporal de la BD SQLite")
    parser.add_argument("--json", action="store_true", help="Salida en JSON")
    args = parser.parse_args(argv)

    result = run_selfcheck(Path(args.db))
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        for step in result["steps"]:
            print(f"[{'OK' if step['ok'] else 'FALLO'}] {step['name']} ({step['detail']})")
        print("RESULTADO:", "OK" if result["ok"] else "FALLO")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
