"""Tests de IA: consultas ad-hoc (snapshot, ask_question, run_text_task), triaje persistente,
resumen IA del informe semanal y migración 2."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlmodel import Session, SQLModel, select

from ai import router as ai_router
from ai.client import AiProvider, ProviderError
from ai.router import AiError, QuestionError, TriageSummary
from app import migrations
from app.models import AiAnalysis, AiQuery, Campaign, Ioc, Tenant, Zone
from reports import weekly
from tests.test_ai_unit import FakeContextCH
from tests.test_reports_unit import FakeCH as ReportFakeCH, WS, WE, make_session as make_report_session


class FakeResult:
    def __init__(self, rows):
        self.result_rows = rows


class SnapshotCH:
    def __init__(self, *, fail=False):
        self.fail = fail
        self.queries: list[tuple[str, dict]] = []

    def query(self, sql, parameters=None, **kwargs):
        if self.fail:
            raise RuntimeError("ClickHouse caído")
        flat = " ".join(sql.split())
        params = dict(parameters or {})
        self.queries.append((flat, params))
        zones = set(params.get("zones") or [])
        if "FROM siem.daily_stats FINAL" in flat:
            rows = [("zone-net", 1000, 20, 10, 50), ("zone-aie", 200, 5, 3, 8), ("zone-cli", 50, 1, 1, 2)]
            return FakeResult([r for r in rows if r[0] in zones])
        # Las consultas de top listas son globales del ámbito (sin zone_id en el SELECT)
        if "GROUP BY client_ip" in flat:
            return FakeResult([("1.2.3.4", 300)] if "zone-net" in zones else [("4.4.4.4", 50)])
        if "GROUP BY asn" in flat:
            return FakeResult([(9009, "M247", 120)] if "zone-net" in zones else [(48090, "TECHOFF", 50)])
        if "GROUP BY path" in flat:
            return FakeResult([("/wp-login.php", 250)] if "zone-net" in zones else [])
        if "GROUP BY user_agent" in flat:
            return FakeResult([("ARTEX-Scanner/1.2", 90)] if "zone-net" in zones else [])
        if "GROUP BY action" in flat:
            return FakeResult([("block", 900)] if "zone-net" in zones else [("block", 40)])
        if "GROUP BY country" in flat:
            return FakeResult([("RU", 12), ("XX", 300)] if "zone-net" in zones else [("XX", 10)])
        raise AssertionError(f"consulta inesperada en snapshot: {flat}")


def make_db(tmp_path):
    eng = create_engine(f"sqlite:///{(tmp_path / 'ask.db').as_posix()}")
    SQLModel.metadata.create_all(eng)
    t0 = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)
    with Session(eng) as s:
        t_a = Tenant(name="alex-proyectos")
        t_b = Tenant(name="cliente-x")
        s.add(t_a)
        s.add(t_b)
        s.flush()
        s.add(Zone(cf_zone_id="zone-net", domain="alexmilla.net", tenant_id=t_a.id, active=True))
        s.add(Zone(cf_zone_id="zone-aie", domain="aiexplore.tech", tenant_id=t_a.id, active=True))
        s.add(Zone(cf_zone_id="zone-cli", domain="client.example", tenant_id=t_b.id, active=True))
        c_net = Campaign(id="cmp-new-net", zone_id="zone-net", started_at=t0, ended_at=t0 + timedelta(minutes=5),
                         event_count=1274, status="new", severity="alta", rule_name="Fuerza bruta",
                         triage_priority=2, triage_one_liner="Revisar fuerza bruta", triaged_at=t0)
        c_conf = Campaign(id="cmp-conf-aie", zone_id="zone-aie", started_at=t0, ended_at=t0 + timedelta(minutes=5),
                          event_count=30, status="confirmed", severity="media")
        c_cli = Campaign(id="cmp-new-cli", zone_id="zone-cli", started_at=t0, ended_at=t0 + timedelta(minutes=5),
                         event_count=5, status="new", severity="baja")
        s.add_all([c_net, c_conf, c_cli])
        s.flush()
        s.add(AiAnalysis(campaign_id="cmp-conf-aie", provider="unsloth", model="m", verdict="brute_force",
                         confidence=0.8, payload=json.dumps({"verdict": "brute_force"}), created_at=t0))
        s.add_all([
            Ioc(type="ip", value="1.2.3.4", source="manual", created_at=t0),
            Ioc(type="ip", value="5.6.7.8", source="manual", created_at=t0),
            Ioc(type="domain", value="malo.example", source="openphish", created_at=t0),
        ])
        s.commit()
    return eng


# --------------------------------------------------------------------------- run_text_task


def test_run_text_task_fallback_texto_y_redaccion(monkeypatch):
    config = {
        "providers": {
            "local": {"base_url": "http://local/v1", "privacy": "local", "redact": False},
            "publico": {"base_url": "https://pub/v1", "privacy": "public", "redact": True},
        },
        "tasks": {"consulta_adhoc": {"chain": ["local:m-local", "publico:m-pub"], "temperature": 0.2}},
    }
    calls: list[dict] = []

    def fake_chat(self, system, user, model, temperature, json_mode=True):
        calls.append({"provider": self.name, "user": user, "json_mode": json_mode, "model": model})
        if self.name == "local":
            raise ProviderError("HTTP 503 de local")
        return "```\n## Respuesta\nRiesgo en **1.2.x.x**\n```"

    monkeypatch.setattr(AiProvider, "chat", fake_chat)
    raw = json.dumps({"top_ips": [{"ip": "1.2.3.4", "eventos": 9}]})
    res = ai_router.run_text_task("consulta_adhoc", "sys", raw, config=config)
    assert res["provider"] == "publico" and res["model"] == "m-pub"
    assert res["text"] == "## Respuesta\nRiesgo en **1.2.x.x**"  # sin vallas de código
    assert [c["provider"] for c in calls] == ["local", "publico"]
    assert all(c["json_mode"] is False for c in calls)
    assert "1.2.3.4" in calls[0]["user"]  # local: sin redactar
    assert "1.2.3.4" not in calls[1]["user"] and "1.2.x.x" in calls[1]["user"]  # público: redactado


def test_run_text_task_respuesta_vacia_pasa_al_siguiente_y_cadena_agotada(monkeypatch):
    config = {
        "providers": {"a": {"base_url": "http://a/v1"}, "b": {"base_url": "http://b/v1"}},
        "tasks": {"resumen_informe": {"chain": ["a:m1", "b:m2"], "temperature": 0.3}},
    }
    replies = {"a": "   ", "b": "Resumen **válido**"}

    def fake_chat(self, system, user, model, temperature, json_mode=True):
        return replies[self.name]

    monkeypatch.setattr(AiProvider, "chat", fake_chat)
    res = ai_router.run_text_task("resumen_informe", "sys", "{}", config=config)
    assert res == {"provider": "b", "model": "m2", "text": "Resumen **válido**"}

    replies["b"] = ""
    with pytest.raises(AiError, match="Toda la cadena 'resumen_informe' falló"):
        ai_router.run_text_task("resumen_informe", "sys", "{}", config=config)
    with pytest.raises(AiError, match="Tarea IA no configurada"):
        ai_router.run_text_task("no-existe", "sys", "{}", config=config)


# --------------------------------------------------------------------------- snapshot y ask_question


def test_build_scope_snapshot_acotado_al_ambito(tmp_path):
    eng = make_db(tmp_path)
    ch = SnapshotCH()
    now = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
    with Session(eng) as s:
        snap = ai_router.build_scope_snapshot(s, ch, ["zone-net", "zone-aie"], now=now)
        assert snap["periodo"] == "2026-12-21 a 2026-12-27 UTC (últimos 7 días)"
        assert snap["ambito"]["dominios"] == ["aiexplore.tech", "alexmilla.net"]
        assert snap["ambito"]["tenants"] == ["alex-proyectos"]
        assert snap["totales_periodo"] == {
            "peticiones": 1200, "bloqueos": 25, "eventos_firewall": 58, "ips_unicas": 13,
        }
        doms = {d["dominio"]: d for d in snap["por_dominio"]}
        assert set(doms) == {"alexmilla.net", "aiexplore.tech"}
        assert doms["alexmilla.net"]["peticiones"] == 1000 and doms["alexmilla.net"]["campanas"] == 1
        assert doms["aiexplore.tech"]["campanas_confirmadas"] == 1
        assert snap["top_ips"] == [{"ip": "1.2.3.4", "eventos": 300}]
        assert snap["top_asn"] == [{"asn": "AS9009", "nombre": "M247", "eventos": 120}]
        assert snap["top_paths"] == [{"path": "/wp-login.php", "eventos": 250}]
        assert snap["top_user_agents"] == [{"user_agent": "ARTEX-Scanner/1.2", "eventos": 90}]
        assert snap["acciones_waf"] == {"block": 900}
        assert snap["paises"] == {"RU": 12, "XX": 300}
        # Campañas: solo del ámbito, con triaje y veredicto IA
        by_id = {c["id"]: c for c in snap["campanas_recientes"]}
        assert set(by_id) == {"cmp-new-net", "cmp-conf-aie"}
        first = by_id["cmp-new-net"]
        assert first["dominio"] == "alexmilla.net" and first["triaje_prioridad"] == 2
        assert first["triaje_resumen"] == "Revisar fuerza bruta" and first["ia_veredicto"] is None
        assert by_id["cmp-conf-aie"]["ia_veredicto"] == "brute_force"
        assert "client.example" not in json.dumps(snap["por_dominio"]) and "cmp-new-cli" not in json.dumps(snap)
        assert snap["iocs"] == {"total": 3, "por_tipo": {"domain": 1, "ip": 2}}
        # Todas las consultas a ClickHouse limitadas a las zonas del ámbito
        for _sql, params in ch.queries:
            assert set(params["zones"]) == {"zone-net", "zone-aie"}
        daily = next(p for q, p in ch.queries if "FROM siem.daily_stats FINAL" in q)
        assert daily["day_from"].isoformat() == "2026-12-21" and daily["day_to"].isoformat() == "2026-12-27"

        with pytest.raises(AiError, match="No hay dominios"):
            ai_router.build_scope_snapshot(s, ch, ["zone-inexistente"], now=now)
        with pytest.raises(AiError, match="ClickHouse"):
            ai_router.build_scope_snapshot(s, None, None, now=now)


def test_ask_question_guarda_historial_y_valida(tmp_path, monkeypatch):
    eng = make_db(tmp_path)
    ch = SnapshotCH()
    seen: dict = {}

    def fake_text_task(task, system, user, *, config=None, **kwargs):
        seen["task"] = task
        seen["system"] = system
        seen["snapshot"] = json.loads(user)
        return {"provider": "fake-local", "model": "modelo-1", "text": "## Respuesta\nEl dominio con más tráfico es **alexmilla.net**."}

    monkeypatch.setattr(ai_router, "run_text_task", fake_text_task)
    ana = SimpleNamespace(id=7, username="ana")
    with Session(eng) as s:
        q = ai_router.ask_question("  ¿Qué dominio tiene más tráfico?  ", user=ana, session=s, ch=ch, zone_ids=["zone-net", "zone-aie"])
        assert q.id is not None and q.user_id == 7 and q.username == "ana"
        assert q.question == "¿Qué dominio tiene más tráfico?"
        assert q.provider == "fake-local" and q.model == "modelo-1"
        assert "alexmilla.net" in q.answer and q.created_at.tzinfo is not None
        assert seen["task"] == "consulta_adhoc" and seen["system"] == ai_router.ASK_SYSTEM_PROMPT
        snap = seen["snapshot"]
        assert {"periodo", "ambito", "totales_periodo", "por_dominio", "top_ips", "top_asn",
                "top_paths", "top_user_agents", "acciones_waf", "paises", "campanas_recientes", "iocs"} <= set(snap)
        assert "client.example" not in json.dumps(snap["por_dominio"])

        # Validaciones de la pregunta: no se llama a la IA ni se guarda nada
        for bad in ("", "   ", "x" * (ai_router.MAX_QUESTION_LENGTH + 1)):
            with pytest.raises(QuestionError):
                ai_router.ask_question(bad, user=ana, session=s, ch=ch, zone_ids=["zone-net"])
        assert len(s.exec(select(AiQuery)).all()) == 1

        # Fallo de ClickHouse -> AiError sin guardar
        with pytest.raises(AiError, match="resumen de datos"):
            ai_router.ask_question("¿algo?", user=ana, session=s, ch=SnapshotCH(fail=True), zone_ids=["zone-net"])
        # Cadena IA caída -> AiError; no se guarda la consulta
        def failing(*args, **kwargs):
            raise AiError("Toda la cadena 'consulta_adhoc' falló")

        monkeypatch.setattr(ai_router, "run_text_task", failing)
        with pytest.raises(AiError, match="cadena"):
            ai_router.ask_question("¿algo?", user=ana, session=s, ch=ch, zone_ids=["zone-net"])
        assert len(s.exec(select(AiQuery)).all()) == 1


# --------------------------------------------------------------------------- triaje persistente


def test_triage_campaigns_save_persiste_prioridad(tmp_path, monkeypatch):
    eng = create_engine(f"sqlite:///{(tmp_path / 'triage.db').as_posix()}")
    SQLModel.metadata.create_all(eng)
    t0 = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)
    with Session(eng) as s:
        tenant = Tenant(name="alex-proyectos")
        s.add(tenant)
        s.flush()
        s.add(Zone(cf_zone_id="zone-net", domain="alexmilla.net", tenant_id=tenant.id, active=True))
        s.add(Campaign(id="cmp-t1", zone_id="zone-net", started_at=t0, ended_at=t0 + timedelta(minutes=5),
                       event_count=10, status="new", severity="alta"))
        s.add(Campaign(id="cmp-t2", zone_id="zone-net", started_at=t0, ended_at=t0 + timedelta(minutes=5),
                       event_count=5, status="confirmed", severity="baja"))
        s.commit()

        def fake_run_task(task, system, user, validators, config=None):
            ctx = json.loads(user)
            return {"provider": "unsloth", "model": "mini",
                    "validated": TriageSummary(campaign_id=ctx["campaign_id"], priority=1, one_liner="Fuerza bruta activa")}

        monkeypatch.setattr(ai_router, "run_task", fake_run_task)
        results = ai_router.triage_campaigns(session=s, ch=FakeContextCH(), save=True)
        assert len(results) == 1 and results[0]["campaign_id"] == "cmp-t1" and results[0]["error"] is None
        c1 = s.get(Campaign, "cmp-t1")
        assert c1.triage_priority == 1 and c1.triage_one_liner == "Fuerza bruta activa"
        assert c1.triaged_at is not None and c1.triaged_at.tzinfo is not None
        assert s.get(Campaign, "cmp-t2").triage_priority is None  # no estaba en new

        # Si la IA falla, no se guarda nada en esa campaña
        c1.triage_priority = None
        c1.triage_one_liner = None
        s.add(c1)
        s.commit()

        def broken(*args, **kwargs):
            raise AiError("proveedores caídos")

        monkeypatch.setattr(ai_router, "run_task", broken)
        results = ai_router.triage_campaigns(session=s, ch=FakeContextCH(), save=True)
        assert results[0]["priority"] is None and "proveedores caídos" in results[0]["error"]
        assert s.get(Campaign, "cmp-t1").triage_priority is None


# --------------------------------------------------------------------------- resumen IA del informe


def test_informe_semanal_con_resumen_ia(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "weasyprint", None)
    session = make_report_session(tmp_path)
    captured: dict = {}

    def fake_text_task(task, system, user, *, config=None, **kwargs):
        captured["task"] = task
        captured["input"] = json.loads(user)
        return {"provider": "orin", "model": "LFM3-1.7B",
                "text": "- **Riesgo** alto en `alexmilla.net`\n- Ataque <script>alert(1)</script> contenido"}

    import ai.router as real_ai_router

    monkeypatch.setattr(real_ai_router, "run_text_task", fake_text_task)
    out = tmp_path / "out"
    res = weekly.generate_weekly_report(WS, WE, session=session, ch=ReportFakeCH(), out_dir=out, ai_summary=True)
    assert res["ai_summary"] == {"ok": True, "provider": "orin", "model": "LFM3-1.7B", "error": None}
    assert captured["task"] == "resumen_informe"
    inp = captured["input"]
    assert inp["periodo"] == "2026-12-20 a 2026-12-26 UTC" and inp["ambito"] == "todos los dominios"
    assert inp["totales"]["requests"] == 1250 and len(inp["dominios"]) == 3
    assert {c["id"] for c in inp["campanas_confirmadas"]} == {"cmp-conf-noai", "cmp-conf-1", "cmp-conf-cli"}
    first = next(c for c in inp["campanas_confirmadas"] if c["id"] == "cmp-conf-1")
    assert first["veredicto"] == "brute_force" and first["mitre"] == ["T1110"] and first["confianza"] == 0.91

    md = (out / "weekly-2026-12-20_2026-12-26.md").read_text(encoding="utf-8")
    assert "## Resumen ejecutivo (IA)" in md
    assert "- **Riesgo** alto en `alexmilla.net`" in md
    html = (out / "weekly-2026-12-20_2026-12-26.html").read_text(encoding="utf-8")
    assert "Resumen ejecutivo (IA)" in html
    assert "<strong>Riesgo</strong>" in html and "<code>alexmilla.net</code>" in html
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    session.close()


def test_informe_semanal_resumen_ia_falla_o_desactivado(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "weasyprint", None)
    session = make_report_session(tmp_path)

    def failing(*args, **kwargs):
        raise AiError("Toda la cadena 'resumen_informe' falló. Último error: orin:m -> HTTP 500")

    import ai.router as real_ai_router

    monkeypatch.setattr(real_ai_router, "run_text_task", failing)
    out = tmp_path / "out-fail"
    res = weekly.generate_weekly_report(WS, WE, session=session, ch=ReportFakeCH(), out_dir=out, ai_summary=True)
    assert res["ai_summary"]["ok"] is False and "resumen_informe" in res["ai_summary"]["error"]
    assert res["paths"]["md"] and res["paths"]["html"]  # el informe se genera igual
    md = (out / "weekly-2026-12-20_2026-12-26.md").read_text(encoding="utf-8")
    assert "## Resumen ejecutivo (IA)" in md and "Resumen IA no disponible" in md
    assert "Toda la cadena 'resumen_informe' falló" in md

    # Desactivado explícitamente: no hay sección ni llamada a la IA
    called = {"n": 0}

    def should_not_be_called(*args, **kwargs):
        called["n"] += 1
        return {"provider": "x", "model": "y", "text": "no"}

    monkeypatch.setattr(real_ai_router, "run_text_task", should_not_be_called)
    out2 = tmp_path / "out-off"
    res2 = weekly.generate_weekly_report(WS, WE, session=session, ch=ReportFakeCH(), out_dir=out2, ai_summary=False)
    assert res2["ai_summary"] is None and called["n"] == 0
    md2 = (out2 / "weekly-2026-12-20_2026-12-26.md").read_text(encoding="utf-8")
    assert "Resumen ejecutivo (IA)" not in md2 and "Resumen IA no disponible" not in md2
    session.close()


# --------------------------------------------------------------------------- migración 2


def test_migracion_2_sobre_bd_en_version_1(tmp_path):
    db = tmp_path / "v1.db"
    eng = create_engine(f"sqlite:///{db.as_posix()}")
    with eng.begin() as conn:
        conn.exec_driver_sql(
            "CREATE TABLE campaign (id VARCHAR PRIMARY KEY, zone_id VARCHAR, started_at DATETIME, "
            "ended_at DATETIME, event_count INTEGER, status VARCHAR, severity VARCHAR, "
            "rule_id TEXT, rule_name TEXT, selector TEXT, dedupe_key TEXT, created_at DATETIME)"
        )
        conn.exec_driver_sql(
            "INSERT INTO campaign (id, zone_id, started_at, event_count, status) "
            "VALUES ('cmp-v1', 'zone-net', '2026-12-27 10:00:00', 3, 'new')"
        )
        conn.exec_driver_sql("PRAGMA user_version = 1")
    assert "aiquery" not in set(__import__("sqlalchemy").inspect(eng).get_table_names())

    applied = migrations.apply_migrations(eng)
    assert applied == [2, 3, 4, 5, 6, 7, 8]
    assert migrations.schema_version(eng) == 8
    cols = {c["name"] for c in __import__("sqlalchemy").inspect(eng).get_columns("campaign")}
    assert {"triage_priority", "triage_one_liner", "triaged_at"} <= cols
    assert "aiquery" in set(__import__("sqlalchemy").inspect(eng).get_table_names())
    with eng.connect() as conn:
        row = conn.exec_driver_sql("SELECT id, triage_priority FROM campaign").one()
    assert tuple(row) == ("cmp-v1", None)
    assert migrations.apply_migrations(eng) == []

    # La tabla aiquery admite el modelo SQLModel
    with Session(eng) as s:
        now = datetime(2026, 12, 27, 11, 0, tzinfo=timezone.utc)
        s.add(AiQuery(user_id=1, username="admin", question="¿?", answer="Sí", provider="p", model="m", created_at=now))
        s.commit()
        got = s.exec(select(AiQuery)).one()
        assert got.question == "¿?" and got.answer == "Sí" and got.created_at.tzinfo is not None
