"""Dobles y helpers para los tests de la consola web (FastAPI TestClient)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from typing import Any, Iterator

from fastapi.testclient import TestClient
from sqlalchemy.engine import Engine
from sqlmodel import Session

from app.auth import hash_password
from app.db import get_engine, init_db
from app.deps import get_ch, get_db
from app.main import create_app
from app.models import AiAnalysis, Campaign, Tenant, User, Zone
from app.timeutils import utcnow
from tests.conftest import FakeResult

PASSWORD = "password123"


def wait_job(client: Any, job_id: int, timeout: float = 20.0) -> dict[str, Any]:
    """Espera a que un trabajo IA termine y devuelve su JSON de estado."""
    import json as _json
    import time as _time

    deadline = _time.monotonic() + timeout
    data: dict[str, Any] | None = None
    while _time.monotonic() < deadline:
        resp = client.get(f"/api/ai/jobs/{job_id}")
        assert resp.status_code == 200, resp.text
        data = resp.json()
        if data["status"] in ("done", "failed", "cancelled"):
            return data
        _time.sleep(0.05)
    raise AssertionError(f"El trabajo IA {job_id} no terminó a tiempo: {data}")


def kpis(html: str) -> dict[str, str]:
    """Extrae las tarjetas KPI del dashboard: etiqueta -> valor."""
    import re as _re

    pairs = _re.findall(
        r'<span class="kpi-label">([^<]+)</span>\s*<span class="kpi-value">([^<]+)</span>',
        html,
    )
    return {label.strip(): value.strip() for label, value in pairs}


def _parse_ch(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)


def event_row(
    dt: datetime,
    zone_id: str,
    ip: str = "1.1.1.1",
    path: str = "/wp-login.php",
    action: str = "block",
    country: str = "NL",
    asn: int = 48090,
    asn_name: str = "TECHOFF SRV LIMITED",
    user_agent: str = "Mozilla/5.0 (test)",
) -> tuple:
    """Fila con las columnas de app.queries.EVENT_COLUMNS."""
    return (
        dt, zone_id, ip, asn, asn_name, country, "", path, 0, action,
        "9ce4e284ff2a486aaa37d642bff5a079", user_agent,
    )


class WebFakeClickHouse:
    """ClickHouse en memoria para las consultas de la consola."""

    def __init__(self) -> None:
        self.daily_rows: list[tuple[date, str, int, int, int, int]] = []
        self.event_rows: list[tuple] = []
        self.unique_ips_by_zone: dict[str, int] = {}
        self.ch_parts_rows: list[tuple] = [
            ("events", 2_500_000, 1234, 3),
            ("daily_stats", 40_000, 90, 1),
        ]
        # Para el contexto de campañas (detección): lista ordenada (subcadena SQL, filas)
        self.context_rows: list[tuple[str, list[tuple]]] | None = None
        self.related_rows: list[tuple] = [("zone-aie", 5)]
        # Para informes semanales: lista ordenada (subcadena SQL, filas)
        self.report_rows: list[tuple[str, list[tuple]]] | None = None
        self.fail = False
        self.queries: list[tuple[str, dict[str, Any]]] = []

    # -- datos de ejemplo -------------------------------------------------
    def add_daily(self, day: date, zone_id: str, requests: int = 0, blocked: int = 0,
                  unique_ips: int = 0, threats: int = 0) -> None:
        self.daily_rows.append((day, zone_id, requests, blocked, unique_ips, threats))

    # -- API de clickhouse-connect ---------------------------------------
    def query(self, sql: str, parameters: dict[str, Any] | None = None, **_: Any) -> FakeResult:
        flat = " ".join(sql.split())
        params = dict(parameters or {})
        self.queries.append((flat, params))
        if self.fail:
            raise RuntimeError("ClickHouse caído")
        if "FROM system.parts" in flat:
            return FakeResult(self.ch_parts_rows)
        if self.report_rows is not None and "FROM siem." in flat:
            for needle, rows in self.report_rows:
                if needle in flat:
                    return FakeResult(rows)
            raise AssertionError(f"consulta de informe inesperada en WebFakeClickHouse: {flat}")
        if self.context_rows is not None and "FROM siem.events" in flat and (
            "zone_id = {zone:String}" in flat or ("zones:Array(String)" in flat and "ips:Array(String)" in flat)
        ):
            if "zone_id = {zone:String}" in flat:
                for needle, rows in self.context_rows:
                    if needle in flat:
                        return FakeResult(rows)
                raise AssertionError(f"consulta de contexto inesperada en WebFakeClickHouse: {flat}")
            return FakeResult(self.related_rows)
        zones = set(str(z) for z in (params.get("zones") or []))
        if "FROM siem.daily_stats FINAL" in flat and "GROUP BY day" in flat:
            agg: dict[date, list[int]] = {}
            for day, zid, req, blk, uniq, thr in self.daily_rows:
                if zid in zones and params["day_from"] <= day <= params["day_to"]:
                    cur = agg.setdefault(day, [0, 0, 0, 0])
                    cur[0] += req
                    cur[1] += blk
                    cur[2] += uniq
                    cur[3] += thr
            return FakeResult([(d, *agg[d]) for d in sorted(agg)])
        if "FROM siem.daily_stats FINAL" in flat and "sum(requests)" in flat:
            agg = [0, 0, 0, 0]
            for day, zid, req, blk, uniq, thr in self.daily_rows:
                if zid in zones and day == params["day"]:
                    agg[0] += req
                    agg[1] += blk
                    agg[2] += uniq
                    agg[3] += thr
            return FakeResult([tuple(agg)])
        if "uniqExact(client_ip)" in flat:
            return FakeResult([(sum(self.unique_ips_by_zone.get(z, 0) for z in zones),)])
        if flat.startswith("SELECT count() FROM siem.events"):
            return FakeResult([(len(self._filter_events(params)),)])
        if "FROM siem.events" in flat and "ORDER BY datetime DESC" in flat:
            rows = sorted(self._filter_events(params), key=lambda r: r[0], reverse=True)
            m = re.search(r"LIMIT (\d+) OFFSET (\d+)", flat)
            assert m, flat
            limit, offset = int(m.group(1)), int(m.group(2))
            return FakeResult([tuple(r[:12]) for r in rows[offset:offset + limit]])
        raise AssertionError(f"consulta inesperada en WebFakeClickHouse: {flat}")

    def _filter_events(self, params: dict[str, Any]) -> list[tuple]:
        ts_from = _parse_ch(params["ts_from"])
        ts_to = _parse_ch(params["ts_to"])
        zones = set(str(z) for z in (params.get("zones") or []))
        ip = params.get("ip")
        path = params.get("path")
        action = params.get("action")
        out: list[tuple] = []
        for row in self.event_rows:
            dt = row[0]
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            if row[1] not in zones or not (ts_from <= dt < ts_to):
                continue
            if ip and row[2] != ip:
                continue
            if path and path.lower() not in str(row[7]).lower():
                continue
            if action and row[9] != action:
                continue
            out.append(row)
        return out


@dataclass
class WebEnv:
    app: Any
    client: TestClient
    engine: Engine
    ch: WebFakeClickHouse
    today: date
    tenant_a: int
    tenant_b: int
    users: dict[str, int]
    zones: dict[str, str]
    campaigns: dict[str, str]
    ch_available: bool = True

    def login(self, username: str, password: str = PASSWORD) -> None:
        self.client.cookies.clear()
        resp = self.client.post("/login", data={"username": username, "password": password})
        assert resp.status_code == 303, resp.text
        assert "siem_session" in resp.cookies or "siem_session" in self.client.cookies

    def logout(self) -> None:
        self.client.cookies.clear()


def build_web_env(tmp_path, monkeypatch) -> WebEnv:
    monkeypatch.setenv("APP_SECRET_KEY", "test-secret-key-for-tests")
    # Aísla SQLite y la info de disco del árbol real del proyecto (source/data, venv...).
    monkeypatch.setenv("SQLITE_PATH", str(tmp_path / "web-test.db"))
    monkeypatch.setenv("SIEM_SYSINFO_BASE_DIR", str(tmp_path))
    monkeypatch.setenv("SIEM_UPDATER_BASE_DIR", str(tmp_path / "updater-base"))
    monkeypatch.setenv("SIEM_REPORTS_OUT", str(tmp_path / "reports-out"))
    monkeypatch.setenv("SIEM_REPORTS_AI", "0")  # informes sin resumen IA salvo test explícito
    # Los trabajos IA en segundo plano abren su propio cliente ClickHouse: que falle rápido en tests
    monkeypatch.setenv("CH_HOST", "127.0.0.1")
    monkeypatch.setenv("CH_PORT", "1")
    (tmp_path / "updater-base").mkdir(parents=True, exist_ok=True)
    engine = get_engine(tmp_path / "web-test.db")
    init_db(engine)
    today = utcnow().date()
    now = utcnow()

    with Session(engine) as s:
        t_a = Tenant(name="alex-proyectos")
        t_b = Tenant(name="cliente-x")
        s.add(t_a)
        s.add(t_b)
        s.flush()
        s.add(Zone(cf_zone_id="zone-net", domain="alexmilla.net", tenant_id=t_a.id, active=True))
        s.add(Zone(cf_zone_id="zone-aie", domain="aiexplore.tech", tenant_id=t_a.id, active=True))
        s.add(Zone(cf_zone_id="zone-cli", domain="client.example", tenant_id=t_b.id, active=True))
        pw_hash = hash_password(PASSWORD)
        admin = User(username="admin", password_hash=pw_hash, role="admin", tenant_id=None)
        analyst = User(username="analyst", password_hash=pw_hash, role="analyst", tenant_id=t_a.id)
        client_user = User(username="client", password_hash=pw_hash, role="client", tenant_id=t_b.id)
        s.add(admin)
        s.add(analyst)
        s.add(client_user)
        s.flush()

        c_net = Campaign(
            id="cmp-20261227-net1", zone_id="zone-net",
            started_at=now - timedelta(hours=3), ended_at=now - timedelta(hours=2),
            event_count=1274, status="new", severity="alta",
        )
        c_aie = Campaign(
            id="cmp-20261226-aie1", zone_id="zone-aie",
            started_at=now - timedelta(days=1), ended_at=now - timedelta(days=1) + timedelta(minutes=30),
            event_count=12, status="confirmed", severity="baja",
        )
        c_cli = Campaign(
            id="cmp-20261227-cli1", zone_id="zone-cli",
            started_at=now - timedelta(hours=1), ended_at=None,
            event_count=999, status="new", severity="critica",
        )
        s.add(c_net)
        s.add(c_aie)
        s.add(c_cli)
        s.flush()
        payload = {
            "verdict": "brute_force",
            "confidence": 0.91,
            "campaign_type": "wordpress_bruteforce",
            "framework_similarity": {"matches": ["ARTEX"], "evidence": "UA y paths de fuerza bruta"},
            "mitre_attack": ["T1110", "T1595.002"],
            "severity": "alta",
            "narrative": "## Resumen\nIntento de **fuerza bruta** contra `/wp-login.php`.\n\n- IPs rotando ASN\n- Sin evidencia de exfiltración",
            "recommended_actions": ["Bloquear ASN en el WAF", "Revisar logs de WordPress"],
            "false_positive_risk": "bajo",
        }
        s.add(AiAnalysis(
            campaign_id=c_net.id, provider="unsloth", model="qwen3-32b",
            verdict="brute_force", confidence=0.91, payload=json.dumps(payload), created_at=now,
        ))
        s.commit()
        ids = {
            "tenant_a": int(t_a.id), "tenant_b": int(t_b.id),
            "users": {"admin": int(admin.id), "analyst": int(analyst.id), "client": int(client_user.id)},
            "zones": {"net": "zone-net", "aie": "zone-aie", "cli": "zone-cli"},
            "campaigns": {"net": c_net.id, "aie": c_aie.id, "cli": c_cli.id},
        }

    ch = WebFakeClickHouse()
    ch.add_daily(today, "zone-net", requests=1000, blocked=20, unique_ips=10, threats=50)
    ch.add_daily(today, "zone-aie", requests=200, blocked=5, unique_ips=3, threats=8)
    ch.add_daily(today, "zone-cli", requests=50, blocked=1, unique_ips=1, threats=2)
    ch.add_daily(today - timedelta(days=1), "zone-net", requests=900, blocked=10, unique_ips=8, threats=30)
    ch.add_daily(today - timedelta(days=1), "zone-aie", requests=150, blocked=2, unique_ips=2, threats=4)
    ch.add_daily(today - timedelta(days=1), "zone-cli", requests=40, blocked=0, unique_ips=1, threats=1)
    ch.add_daily(today - timedelta(days=5), "zone-net", requests=500, blocked=5, unique_ips=5, threats=5)
    ch.unique_ips_by_zone = {"zone-net": 12, "zone-aie": 4, "zone-cli": 2}

    def at(day: date, hour: int, minute: int = 0) -> datetime:
        return datetime.combine(day, time(hour, minute), tzinfo=timezone.utc)

    ch.event_rows = [
        event_row(at(today, 10), "zone-net", ip="1.1.1.1", path="/wp-login.php", action="block"),
        event_row(at(today, 9), "zone-net", ip="2.2.2.2", path="/xmlrpc.php", action="managed_challenge"),
        event_row(at(today - timedelta(days=1), 23), "zone-net", ip="1.1.1.1", path="/wp-login.php", action="block"),
        event_row(at(today, 8), "zone-aie", ip="3.3.3.3", path="/index.php", action="block"),
        event_row(at(today, 7), "zone-cli", ip="4.4.4.4", path="/admin", action="block"),
        event_row(at(today - timedelta(days=40), 7), "zone-net", ip="9.9.9.9", path="/old", action="block"),
    ]

    app = create_app(secret_key="test-secret-key-for-tests", init_database=False)
    env = WebEnv(
        app=app, client=None, engine=engine, ch=ch, today=today,
        tenant_a=ids["tenant_a"], tenant_b=ids["tenant_b"], users=ids["users"],
        zones=ids["zones"], campaigns=ids["campaigns"],
    )

    def override_db() -> Iterator[Session]:
        with Session(engine) as s:
            yield s

    def override_ch() -> Iterator[Any]:
        yield ch if env.ch_available else None

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_ch] = override_ch
    env.client = TestClient(app, follow_redirects=False)
    return env
