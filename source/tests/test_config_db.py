"""Tests de configuración (.env / config.yaml) y capa SQLite."""
from __future__ import annotations

from sqlalchemy import inspect
from sqlmodel import select

from app.db import ensure_tenant, get_engine, init_db, upsert_zone
from app.models import Tenant, Zone
from config_loader import BASE_DIR, load_config, load_env


def test_load_config_loads_real_project_file():
    cfg = load_config()
    assert cfg["general"]["retention_raw_days"] == 90
    assert cfg["tenancy"]["default_tenant"] == "alex-proyectos"
    assert cfg["cloudflare"]["fetch_limit"] == 1000
    assert cfg["cloudflare"]["overlap_minutes"] == 10
    assert isinstance(cfg["cloudflare"]["datasets"], list)


def test_load_custom_config_path(tmp_path):
    p = tmp_path / "config.yaml"
    p.write_text("general:\n  retention_raw_days: 30\ntenancy:\n  default_tenant: demo\n", encoding="utf-8")
    cfg = load_config(p)
    assert cfg["general"]["retention_raw_days"] == 30
    assert cfg["tenancy"]["default_tenant"] == "demo"


def test_load_env_parses_file_and_does_not_override(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join([
            "# comentario",
            "CF_API_TOKEN=abc123",
            "CH_PASSWORD='secreto con espacios'   # comentario entrecomillado",
            "CH_USER=siem   # usuario dedicado",
            'export CH_HOST="10.0.0.5"',
            "MISTRAL_API_KEY=",
            "linea sin igual",
        ]),
        encoding="utf-8",
    )
    for key in ("CF_API_TOKEN", "CH_PASSWORD", "CH_USER", "CH_HOST", "MISTRAL_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("CF_API_TOKEN", "ya-definido")

    loaded = load_env(env_file)

    assert loaded == env_file
    assert __import__("os").environ["CF_API_TOKEN"] == "ya-definido"  # no se sobrescribe
    assert __import__("os").environ["CH_PASSWORD"] == "secreto con espacios"
    assert __import__("os").environ["CH_USER"] == "siem"
    assert __import__("os").environ["CH_HOST"] == "10.0.0.5"
    assert __import__("os").environ["MISTRAL_API_KEY"] == ""


def test_load_env_missing_file_returns_none(tmp_path):
    assert load_env(tmp_path / "no-existe.env") is None


def test_init_db_creates_all_tables(tmp_path):
    engine = get_engine(tmp_path / "x.db")
    init_db(engine)
    init_db(engine)  # idempotente
    tables = set(inspect(engine).get_table_names())
    assert {"tenant", "zone", "user", "campaign", "aianalysis", "ioc", "pollstate"} <= tables


def test_upsert_zone_creates_tenants_and_respects_mapping(session, cfg):
    t_default = upsert_zone(session, "zone-1", "alexmilla.net", cfg)
    session.commit()
    t_client = upsert_zone(session, "zone-2", "client.example", cfg)
    session.commit()

    assert t_default != t_client
    tenants = {t.name: t for t in session.exec(select(Tenant)).all()}
    assert set(tenants) == {"alex-proyectos", "cliente-x"}
    assert tenants["alex-proyectos"].id == t_default
    assert tenants["cliente-x"].id == t_client

    z1 = session.get(Zone, "zone-1")
    z2 = session.get(Zone, "zone-2")
    assert z1.domain == "alexmilla.net" and z1.tenant_id == t_default and z1.active
    assert z2.domain == "client.example" and z2.tenant_id == t_client

    # Re-ejecutar es idempotente
    assert upsert_zone(session, "zone-1", "alexmilla.net", cfg) == t_default
    session.commit()
    assert len(session.exec(select(Tenant)).all()) == 2
    assert len(session.exec(select(Zone)).all()) == 2

    # Cambiar el mapeo de tenant reasigna la zona existente
    cfg2 = {**cfg, "tenancy": {**cfg["tenancy"], "zone_tenant_map": {"alexmilla.net": "cliente-x"}}}
    assert upsert_zone(session, "zone-1", "alexmilla.net", cfg2) == t_client
    session.commit()
    assert session.get(Zone, "zone-1").tenant_id == t_client


def test_ensure_tenant_reuses_existing(session):
    t1 = ensure_tenant(session, "acme")
    session.commit()
    t2 = ensure_tenant(session, "acme")
    assert t1.id == t2.id
    assert len(session.exec(select(Tenant)).all()) == 1


def test_base_dir_points_to_source():
    assert (BASE_DIR / "config" / "config.yaml").is_file()
    assert (BASE_DIR / "sql" / "init_clickhouse.sql").is_file()
