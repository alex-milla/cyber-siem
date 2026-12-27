"""Tests del informe semanal: datos, render MD/HTML, PDF opcional, listado y scope."""
from __future__ import annotations

import json
import sys
import types
from datetime import date, datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlmodel import Session, SQLModel

from app.models import AiAnalysis, Campaign, Tenant, Zone
from reports import weekly


class FakeResult:
    def __init__(self, rows):
        self.result_rows = rows


STATS_ROWS = [
    ("zone-net", 1000, 20, 10, 50),
    ("zone-aie", 200, 5, 3, 8),
    ("zone-cli", 50, 1, 1, 2),
]
TOP_IP_ROWS = [("zone-net", "1.2.3.4", 300), ("zone-aie", "3.3.3.3", 20), ("zone-cli", "4.4.4.4", 50)]
TOP_ASN_ROWS = [("zone-net", 9009, "M247", 120), ("zone-cli", 48090, "TECHOFF", 50)]
TOP_PATH_ROWS = [("zone-net", "/wp-login.php", 250)]


class FakeCH:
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
            return FakeResult([r for r in STATS_ROWS if r[0] in zones])
        if "GROUP BY zone_id, client_ip" in flat:
            return FakeResult([r for r in TOP_IP_ROWS if r[0] in zones])
        if "GROUP BY zone_id, asn" in flat:
            return FakeResult([r for r in TOP_ASN_ROWS if r[0] in zones])
        if "GROUP BY zone_id, path" in flat:
            return FakeResult([r for r in TOP_PATH_ROWS if r[0] in zones])
        raise AssertionError(f"consulta inesperada en el informe: {flat}")


WS, WE = date(2026, 12, 20), date(2026, 12, 26)


def make_session(tmp_path):
    eng = create_engine(f"sqlite:///{(tmp_path / 'rep.db').as_posix()}")
    SQLModel.metadata.create_all(eng)
    with Session(eng) as s:
        t_a = Tenant(name="alex-proyectos")
        t_b = Tenant(name="cliente-x")
        s.add(t_a)
        s.add(t_b)
        s.flush()
        s.add(Zone(cf_zone_id="zone-net", domain="alexmilla.net", tenant_id=t_a.id, active=True))
        s.add(Zone(cf_zone_id="zone-aie", domain="aiexplore.tech", tenant_id=t_a.id, active=True))
        s.add(Zone(cf_zone_id="zone-cli", domain="client.example", tenant_id=t_b.id, active=True))
        in_week = datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc)
        narrative = "## Resumen\nAtaque **fuerte** contra `/wp-login.php` <script>alert(1)</script>"
        payload = {
            "verdict": "brute_force", "confidence": 0.91, "campaign_type": "wordpress_bruteforce",
            "framework_similarity": {"matches": ["ARTEX"], "evidence": "UA"},
            "mitre_attack": ["T1110"], "severity": "alta", "narrative": narrative,
            "recommended_actions": ["Bloquear ASN"], "false_positive_risk": "bajo",
        }
        c1 = Campaign(id="cmp-conf-1", zone_id="zone-net", started_at=in_week, ended_at=in_week + timedelta(hours=1),
                      event_count=1274, status="confirmed", severity="alta", rule_name="Fuerza bruta wp-login")
        c2 = Campaign(id="cmp-conf-cli", zone_id="zone-cli", started_at=in_week, ended_at=in_week + timedelta(minutes=10),
                      event_count=30, status="confirmed", severity="media")
        c3 = Campaign(id="cmp-conf-noai", zone_id="zone-net", started_at=in_week + timedelta(days=1),
                      ended_at=in_week + timedelta(days=1, minutes=5), event_count=60, status="confirmed", severity="baja")
        c4 = Campaign(id="cmp-new-1", zone_id="zone-net", started_at=in_week + timedelta(days=2),
                      ended_at=in_week + timedelta(days=2, minutes=5), event_count=15, status="new", severity="critica")
        c5 = Campaign(id="cmp-old-conf", zone_id="zone-aie", started_at=datetime(2026, 11, 1, tzinfo=timezone.utc),
                      ended_at=datetime(2026, 11, 1, 1, tzinfo=timezone.utc), event_count=5, status="confirmed", severity="alta")
        s.add_all([c1, c2, c3, c4, c5])
        s.flush()
        s.add(AiAnalysis(campaign_id="cmp-conf-1", provider="unsloth", model="qwen3-32b", verdict="brute_force",
                         confidence=0.91, payload=json.dumps(payload), created_at=in_week))
        # Análisis antiguo + uno nuevo: se usa el más reciente
        s.add(AiAnalysis(campaign_id="cmp-conf-1", provider="old", model="m-old", verdict="unknown", confidence=0.2,
                         payload=json.dumps({**payload, "verdict": "unknown", "narrative": "viejo"}),
                         created_at=in_week - timedelta(days=1)))
        s.commit()
    return Session(eng)


@pytest.fixture(autouse=True)
def _sin_ia_por_defecto(monkeypatch):
    # Los tests de generación no deben llamar a proveedores IA salvo que se pida
    monkeypatch.setenv("SIEM_REPORTS_AI", "0")


@pytest.fixture
def no_weasyprint(monkeypatch):
    monkeypatch.setitem(sys.modules, "weasyprint", None)  # import weasyprint -> ImportError


def test_generate_informe_global_md_html_sin_weasyprint(tmp_path, no_weasyprint):
    session = make_session(tmp_path)
    ch = FakeCH()
    out = tmp_path / "out"
    res = weekly.generate_weekly_report(WS, WE, session=session, ch=ch, out_dir=out)

    assert res["week_start"] == "2026-12-20" and res["week_end"] == "2026-12-26"
    assert res["base"] == "weekly-2026-12-20_2026-12-26"
    assert res["scope_key"] is None
    assert res["zones"] == 3 and res["campaigns_confirmed"] == 3
    assert res["paths"]["md"].endswith("weekly-2026-12-20_2026-12-26.md")
    assert res["paths"]["html"].endswith("weekly-2026-12-20_2026-12-26.html")
    assert res["paths"]["pdf"] is None and "weasyprint" in res["pdf_error"]
    assert not (out / "weekly-2026-12-20_2026-12-26.pdf").exists()

    md = (out / "weekly-2026-12-20_2026-12-26.md").read_text(encoding="utf-8")
    assert "# Informe semanal SIEM-LXC (2026-12-20 a 2026-12-26)" in md
    assert "Ámbito: todos los dominios" in md
    # Tabla por dominio con agregados
    assert "| alexmilla.net | alex-proyectos | 1000 | 20 | 10 | 50 | 3 | 2 |" in md
    assert "| aiexplore.tech | alex-proyectos | 200 | 5 | 3 | 8 | 0 | 0 |" in md
    assert "| client.example | cliente-x | 50 | 1 | 1 | 2 | 1 | 1 |" in md
    # Totales
    assert "**Peticiones:** 1250" in md and "**Bloqueos:** 26" in md and "**Eventos de firewall:** 60" in md
    assert "**Campañas detectadas:** 4 (3 confirmadas)" in md
    # Top listas
    assert "**Top IPs:** `1.2.3.4` (300)" in md
    assert "**Top ASN:** AS9009 M247 (120)" in md
    assert "**Top paths:** `/wp-login.php` (250)" in md
    # Campañas confirmadas del periodo: con análisis (el más reciente), sin análisis y de otro tenant
    assert "### cmp-conf-1 (alexmilla.net) - severidad alta" in md
    assert "veredicto `brute_force`, confianza 91%" in md
    assert "(unsloth/qwen3-32b)" in md and "viejo" not in md
    assert "**Frameworks similares:** ARTEX" in md and "**MITRE ATT&CK:** T1110" in md
    assert "Ataque **fuerte** contra `/wp-login.php`" in md
    assert "- Bloquear ASN" in md
    assert "### cmp-conf-cli (client.example)" in md
    assert "### cmp-conf-noai (alexmilla.net)" in md and "_Sin análisis IA._" in md
    assert "cmp-new-1" not in md  # new no entra en confirmadas
    assert "cmp-old-conf" not in md  # fuera del periodo
    # Parámetros de las consultas
    daily = next(p for q, p in ch.queries if "FROM siem.daily_stats FINAL" in q)
    assert daily["day_from"] == WS and daily["day_to"] == WE
    assert set(daily["zones"]) == {"zone-net", "zone-aie", "zone-cli"}
    events_q = next(p for q, p in ch.queries if "GROUP BY zone_id, client_ip" in q)
    assert events_q["ts_from"] == "2026-12-20 00:00:00" and events_q["ts_to"] == "2026-12-27 00:00:00"

    html = (out / "weekly-2026-12-20_2026-12-26.html").read_text(encoding="utf-8")
    assert "<title>Informe semanal SIEM-LXC (2026-12-20 a 2026-12-26)</title>" in html
    assert "alexmilla.net" in html and "client.example" in html
    # El HTML escapa el contenido no confiable (narrativa IA) y renderiza solo Markdown seguro
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<strong>fuerte</strong>" in html and "<code>/wp-login.php</code>" in html
    assert "severidad alta" in html and "AS9009 M247" in html
    session.close()


def test_generate_informe_con_scope_sufijo_y_solo_sus_zonas(tmp_path, no_weasyprint):
    session = make_session(tmp_path)
    ch = FakeCH()
    out = tmp_path / "out"
    key = weekly.scope_key_for_zones(["zone-net", "zone-aie"])
    assert len(key) == 8
    res = weekly.generate_weekly_report(
        WS, WE, zone_ids=["zone-net", "zone-aie"], scope_key=key,
        scope_label="tenant alex-proyectos", session=session, ch=ch, out_dir=out,
    )
    assert res["base"] == f"weekly-2026-12-20_2026-12-26-{key}"
    assert res["scope_key"] == key and res["zones"] == 2 and res["campaigns_confirmed"] == 2
    md = (out / f"{res['base']}.md").read_text(encoding="utf-8")
    assert "Ámbito: tenant alex-proyectos" in md
    assert "alexmilla.net" in md and "aiexplore.tech" in md
    assert "client.example" not in md and "cmp-conf-cli" not in md
    assert "**Peticiones:** 1200" in md  # 1000 + 200
    daily = next(p for q, p in ch.queries if "FROM siem.daily_stats FINAL" in q)
    assert set(daily["zones"]) == {"zone-net", "zone-aie"}

    # Listado filtrado por ámbito: un informe con sufijo no aparece en el listado global
    assert weekly.list_reports(out, "") == []
    scoped = weekly.list_reports(out, key)
    assert [r["base"] for r in scoped] == [res["base"]]
    assert {"md", "html"} <= set(scoped[0]["files"])
    assert scoped[0]["modified_at"].tzinfo is not None
    assert weekly.list_reports(out, "deadbeef") == []
    assert weekly.list_reports(tmp_path / "no-existe", "") == []
    session.close()


def test_generate_pdf_con_weasyprint_simulado(tmp_path, monkeypatch):
    captured: dict = {}

    class FakeHTML:
        def __init__(self, string=None, base_url=None):
            captured["html"] = string
            captured["base_url"] = base_url

        def write_pdf(self, path):
            captured["path"] = path
            with open(path, "wb") as fh:
                fh.write(b"%PDF-1.4 fake")

    fake_module = types.ModuleType("weasyprint")
    fake_module.HTML = FakeHTML  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "weasyprint", fake_module)

    session = make_session(tmp_path)
    out = tmp_path / "out"
    res = weekly.generate_weekly_report(WS, WE, session=session, ch=FakeCH(), out_dir=out)
    assert res["pdf_error"] is None
    pdf_path = out / "weekly-2026-12-20_2026-12-26.pdf"
    assert res["paths"]["pdf"] == str(pdf_path)
    assert pdf_path.read_bytes().startswith(b"%PDF-1.4")
    assert "/wp-login.php" in captured["html"] and captured["base_url"] == str(weekly.TEMPLATES_DIR)
    items = weekly.list_reports(out, "")
    assert "pdf" in items[0]["files"]
    session.close()


def test_generate_errores_de_validacion(tmp_path, no_weasyprint):
    session = make_session(tmp_path)
    ch = FakeCH()
    out = tmp_path / "out"
    with pytest.raises(weekly.ReportError, match="posterior"):
        weekly.generate_weekly_report(date(2026, 12, 26), date(2026, 12, 20), session=session, ch=ch, out_dir=out)
    with pytest.raises(weekly.ReportError, match="rango máximo"):
        weekly.generate_weekly_report(date(2026, 11, 1), date(2026, 12, 26), session=session, ch=ch, out_dir=out)
    with pytest.raises(weekly.ReportError, match="ClickHouse"):
        weekly.generate_weekly_report(WS, WE, session=session, ch=None, out_dir=out)
    with pytest.raises(weekly.ReportError, match="No hay dominios"):
        weekly.generate_weekly_report(WS, WE, zone_ids=["zone-inexistente"], session=session, ch=ch, out_dir=out)
    with pytest.raises(weekly.ReportError, match="Identificador de ámbito"):
        weekly.generate_weekly_report(WS, WE, scope_key="NO-VALIDO", session=session, ch=ch, out_dir=out)
    with pytest.raises(weekly.ReportError, match="datos del informe"):
        weekly.generate_weekly_report(WS, WE, session=session, ch=FakeCH(fail=True), out_dir=out)
    assert not out.exists() or list(out.iterdir()) == []

    # Semana por defecto: últimos 7 días completos (ayer hacia atrás)
    assert weekly.default_week(date(2026, 12, 27)) == (date(2026, 12, 20), date(2026, 12, 26))
    res = weekly.generate_weekly_report(session=session, ch=ch, out_dir=tmp_path / "def", now=datetime(2026, 12, 27, 8, 0, tzinfo=timezone.utc))
    assert res["week_start"] == "2026-12-20" and res["week_end"] == "2026-12-26"
    session.close()


def test_resolve_report_file_validacion(tmp_path, no_weasyprint):
    session = make_session(tmp_path)
    out = tmp_path / "out"
    key = "abc12345"
    res = weekly.generate_weekly_report(WS, WE, zone_ids=["zone-net"], scope_key=key, session=session, ch=FakeCH(), out_dir=out)
    md_name = f"{res['base']}.md"
    path, scope = weekly.resolve_report_file(md_name, out)
    assert path is not None and scope == key
    path2, scope2 = weekly.resolve_report_file("weekly-2026-12-20_2026-12-26.md", out)
    assert path2 is None and scope2 == ""
    for bad in ("../x.md", "weekly-x.md", "no-existe.md", "weekly-2026-12-20_2026-12-26.pdf", "a/b.md"):
        assert weekly.resolve_report_file(bad, out) == (None, "")
    session.close()
