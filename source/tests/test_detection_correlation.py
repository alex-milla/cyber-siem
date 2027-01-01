"""Tests de correlación, creación de campañas, contexto IA, IoC matching y migración 1."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, SQLModel, select

from app import migrations
from app.models import Campaign, Ioc, Tenant, Zone
from detection import correlation, engine
from detection.engine import Detection


class FakeResult:
    def __init__(self, rows):
        self.result_rows = rows


class FakeCH:
    def __init__(self, responder):
        self.responder = responder
        self.queries: list[tuple[str, dict]] = []

    def query(self, sql, parameters=None, **kwargs):
        params = dict(parameters or {})
        self.queries.append((sql, params))
        res = self.responder(sql, params)
        if isinstance(res, Exception):
            raise res
        return FakeResult(res)


def make_det(
    rule_id="wp-login-bruteforce",
    *,
    rule_name="Fuerza bruta",
    severity="media",
    zone="zone-net",
    tenant=1,
    group_by=("client_ip", "zone_id"),
    group_values=None,
    bucket=None,
    count=120,
    first=None,
    last=None,
    where=None,
):
    base = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)
    bucket = bucket or base
    first = first or bucket + timedelta(seconds=5)
    last = last or bucket + timedelta(minutes=4)
    if group_values is None:
        group_values = {"client_ip": "1.2.3.4", "zone_id": zone} if "client_ip" in group_by else {"zone_id": zone}
    return Detection(
        rule_id=rule_id, rule_name=rule_name, severity=severity, tags=[], zone_id=zone,
        tenant_id=tenant, group_by=list(group_by), group_values=group_values, bucket=bucket,
        count=count, first_seen=first, last_seen=last,
        where=where if where is not None else {"path_in": ["/wp-login.php"]},
        window_minutes=5,
    )


def make_db(tmp_path):
    eng = create_engine(f"sqlite:///{(tmp_path / 'det.db').as_posix()}")
    SQLModel.metadata.create_all(eng)
    return eng


# --------------------------------------------------------------------------- correlate


def test_correlate_fusiona_por_ip_misma_zona_y_ventana_24h():
    t = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)
    d1 = make_det("wp-login-bruteforce", severity="media", bucket=t, count=60)
    # Misma IP, misma zona, otra regla (mismo pivote IP), 3 horas despues
    d2 = make_det("wp-user-enumeration", severity="alta", bucket=t + timedelta(hours=3), count=30)
    # Otra zona: no se fusiona
    d3 = make_det("wp-login-bruteforce", zone="zone-aie", bucket=t, count=10,
                  group_values={"client_ip": "1.2.3.4", "zone_id": "zone-aie"})
    # Misma zona pero > 24 h de separacion: no se fusiona
    d4 = make_det("wp-login-bruteforce", bucket=t + timedelta(hours=30), count=55)
    # Otra IP y otra regla en el mismo bucket: no se fusiona con la primera
    d5 = make_det("sensitive-path-probe", bucket=t, count=70,
                  group_values={"client_ip": "9.9.9.9", "zone_id": "zone-net"},
                  where={"path_regex": "/\\.env"})

    clusters = correlation.correlate([d1, d2, d3, d4, d5])
    assert len(clusters) == 4
    by_key = {(c["zone_id"], c["started_at"].hour, tuple(c["rule_ids"])): c for c in clusters}
    merged = next(c for c in clusters if c["started_at"].hour == 10 and c["zone_id"] == "zone-net"
                  and c["rule_ids"] == ["wp-login-bruteforce", "wp-user-enumeration"])
    assert merged["severity"] == "alta"  # maxima de las detecciones
    assert merged["event_count"] == 90
    assert merged["ended_at"] == (t + timedelta(hours=3, minutes=4))
    assert merged["tenant_id"] == 1
    # Selector con las dos reglas y sus grupos
    rules = merged["selector"]["rules"]
    assert [r["rule_id"] for r in rules] == ["wp-login-bruteforce", "wp-user-enumeration"]
    assert rules[0]["groups"][0]["values"]["client_ip"] == "1.2.3.4"
    assert merged["dedupe_key"]
    assert by_key  # usado


def test_correlate_misma_regla_por_patron_en_zona_y_dedupe_estable():
    t = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)
    # Regla agrupada solo por zona (patron UA): dos buckets distintos -> misma campana
    a = make_det("artex-scanner-ua", zone="zone-net", group_by=("zone_id",), group_values={"zone_id": "zone-net"},
                 bucket=t, count=2, where={"ua_regex": "(?i)artex"}, severity="alta")
    b = make_det("artex-scanner-ua", zone="zone-net", group_by=("zone_id",), group_values={"zone_id": "zone-net"},
                 bucket=t + timedelta(hours=2), count=3, where={"ua_regex": "(?i)artex"}, severity="alta")
    clusters = correlation.correlate([a, b])
    assert len(clusters) == 1
    c = clusters[0]
    assert c["event_count"] == 5 and c["severity"] == "alta"
    # Mismo conjunto de detecciones (en otro orden) -> mismo dedupe_key
    again = correlation.correlate([b, a])
    assert again[0]["dedupe_key"] == c["dedupe_key"]
    # Una deteccion nueva cambia la clave
    c2 = make_det("artex-scanner-ua", zone="zone-net", group_by=("zone_id",), group_values={"zone_id": "zone-net"},
                  bucket=t + timedelta(hours=4), count=1, where={"ua_regex": "(?i)artex"}, severity="alta")
    assert correlation.correlate([a, b, c2])[0]["dedupe_key"] != c["dedupe_key"]
    # ASN compartido (no nulo) tambien fusiona
    x = make_det("r1", group_by=("client_ip", "zone_id", "asn"), group_values={"client_ip": "1.1.1.1", "zone_id": "z", "asn": 9009})
    y = make_det("r2", group_by=("client_ip", "zone_id", "asn"), group_values={"client_ip": "2.2.2.2", "zone_id": "z", "asn": 9009})
    assert len(correlation.correlate([x, y])) == 1
    # ASN 0 no fusiona por si mismo
    x0 = make_det("r1", group_by=("client_ip", "zone_id", "asn"), group_values={"client_ip": "1.1.1.1", "zone_id": "z", "asn": 0})
    y0 = make_det("r2", group_by=("client_ip", "zone_id", "asn"), group_values={"client_ip": "2.2.2.2", "zone_id": "z", "asn": 0})
    assert len(correlation.correlate([x0, y0])) == 2
    assert correlation.correlate([]) == []


# --------------------------------------------------------------------------- run_detection / persistencia


def test_run_detection_crea_campanas_y_deduplica_entre_pasadas(tmp_path):
    eng = make_db(tmp_path)
    t = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)
    with Session(eng) as s:
        tenant = Tenant(name="alex-proyectos")
        s.add(tenant)
        s.flush()
        s.add(Zone(cf_zone_id="zone-net", domain="alexmilla.net", tenant_id=tenant.id, active=True))
        s.commit()
        tenant_id = int(tenant.id)

        rules = [
            engine.validate_rule({
                "id": "wp-login-bruteforce", "name": "Fuerza bruta", "severity": "media",
                "detection": {"stream": "firewall", "where": {"path_in": ["/wp-login.php"]},
                              "group_by": ["client_ip", "zone_id"], "window_minutes": 5, "min_events": 50},
            }),
            engine.validate_rule({
                "id": "wp-user-enumeration", "name": "Enumeracion WP", "severity": "alta",
                "detection": {"stream": "firewall", "where": {"path_regex": "/wp-json/wp/v2/users"},
                              "group_by": ["client_ip", "zone_id"], "window_minutes": 10, "min_events": 5},
            }),
        ]

        def responder(sql, params):
            if "GROUP BY client_ip, zone_id, bucket" in sql and "r_paths" in params:
                return [("1.2.3.4", "zone-net", t, 80, t, t + timedelta(minutes=2), tenant_id)]
            if "GROUP BY client_ip, zone_id, bucket" in sql and "r_path_re" in params:
                return [("1.2.3.4", "zone-net", t, 12, t, t + timedelta(minutes=3), tenant_id)]
            if sql.startswith("SELECT count() FROM siem.events WHERE zone_id = {zone:String}"):
                assert params["zone"] == "zone-net"
                return [(92,)]
            raise AssertionError(sql)

        ch = FakeCH(responder)
        since, until = t - timedelta(hours=6), t + timedelta(hours=6)
        result = correlation.run_detection(s, ch, rules, since, until, whitelist=None)
        assert result["errors"] == []
        assert result["detections"] == 2 and result["clusters"] == 1
        assert result["created_count"] == 1 and result["skipped_count"] == 0
        cid = result["created_ids"][0]
        assert cid.startswith("cmp-20261227-")

        campaign = s.get(Campaign, cid)
        assert campaign is not None
        assert campaign.zone_id == "zone-net"
        assert campaign.status == "new" and campaign.severity == "alta"
        assert campaign.started_at == t and campaign.ended_at == t + timedelta(minutes=3)
        assert campaign.event_count == 92  # conteo exacto de ClickHouse
        assert "wp-login-bruteforce" in campaign.rule_id and "wp-user-enumeration" in campaign.rule_id
        assert "Fuerza bruta" in campaign.rule_name
        assert campaign.dedupe_key and campaign.created_at is not None
        selector = __import__("json").loads(campaign.selector)
        assert len(selector["rules"]) == 2

        # Segunda pasada con las mismas detecciones: no duplica
        result2 = correlation.run_detection(s, ch, rules, since, until, whitelist=None)
        assert result2["created_count"] == 0 and result2["skipped_count"] == 1
        assert len(s.exec(select(Campaign)).all()) == 1

        # dry_run no escribe
        result3 = correlation.run_detection(s, ch, rules, since, until, whitelist=None, dry_run=True)
        assert result3["created_count"] == 1 and result3["created_ids"] == []
        assert result3["campaigns"][0]["id"] is None
        assert len(s.exec(select(Campaign)).all()) == 1


# --------------------------------------------------------------------------- IoC matching / classify


def test_match_iocs_y_classify_ips():
    iocs = [
        Ioc(type="ip", value="5.6.7.8", source="manual", created_at=datetime.now(timezone.utc)),
        Ioc(type="user_agent", value="ARTEX", source="artex", created_at=datetime.now(timezone.utc)),
        Ioc(type="user_agent", value=r"(?i)nuclei", source="manual", created_at=datetime.now(timezone.utc)),
        Ioc(type="path_pattern", value="/xmlrpc.php", source="manual", created_at=datetime.now(timezone.utc)),
        Ioc(type="asn", value="AS9009", source="manual", created_at=datetime.now(timezone.utc)),
        Ioc(type="domain", value="evil.example", source="manual", created_at=datetime.now(timezone.utc)),
        Ioc(type="ip", value="9.9.9.9", source="manual", created_at=datetime.now(timezone.utc)),
    ]
    matches = correlation.match_iocs(
        iocs,
        ips=["1.2.3.4", "5.6.7.8"],
        user_agents=["ARTEX-Scanner/1.2", "Nuclei - Open-source project"],
        paths=["/wp-login.php", "/xmlrpc.php"],
        asns=["AS9009", "AS48090"],
    )
    assert matches == ["asn:AS9009", "ip:5.6.7.8", "path:/xmlrpc.php", "ua:(?i)nuclei", "ua:ARTEX"]
    assert correlation.match_iocs(iocs, ips=[], user_agents=[], paths=[], asns=[]) == []

    assert correlation.classify_ips(0, []) == "unknown"
    assert correlation.classify_ips(1, [{"ips": 1}]) == "single_ip"
    assert correlation.classify_ips(5, [{"ips": 5}]) == "single_asn"
    assert correlation.classify_ips(10, [{"ips": 2}, {"ips": 2}]) == "distributed_pools"
    assert correlation.classify_ips(3, [{"ips": 1}, {"ips": 1}]) == "multiple_ips"


# --------------------------------------------------------------------------- contexto


def test_build_campaign_context_devuelve_json_de_la_spec(tmp_path):
    eng = make_db(tmp_path)
    t0 = datetime(2026, 12, 26, 22, 0, tzinfo=timezone.utc)
    t1 = datetime(2026, 12, 26, 23, 40, tzinfo=timezone.utc)
    with Session(eng) as s:
        tenant = Tenant(name="alex-proyectos")
        s.add(tenant)
        s.flush()
        s.add(Zone(cf_zone_id="zone-net", domain="alexmilla.net", tenant_id=tenant.id, active=True))
        s.add(Zone(cf_zone_id="zone-aie", domain="aiexplore.tech", tenant_id=tenant.id, active=True))
        selector = {"version": 1, "rules": [{
            "rule_id": "wp-login-bruteforce", "name": "Fuerza bruta", "severity": "media",
            "where": {"path_in": ["/wp-login.php", "/xmlrpc.php"]},
            "group_by": ["client_ip", "zone_id"], "window_minutes": 5,
            "groups": [{"values": {"client_ip": "1.2.3.4", "zone_id": "zone-net"}, "count": 1274}],
        }]}
        s.add(Campaign(
            id="cmp-20261226-a3f", zone_id="zone-net", started_at=t0, ended_at=t1,
            event_count=1274, status="new", severity="media", selector=__import__("json").dumps(selector),
        ))
        s.add(Ioc(type="ip", value="5.6.7.8", source="manual", created_at=t0))
        s.add(Ioc(type="user_agent", value="ARTEX", source="artex", created_at=t0))
        s.add(Ioc(type="path_pattern", value="/xmlrpc.php", source="manual", created_at=t0))
        s.add(Ioc(type="domain", value="evil.example", source="manual", created_at=t0))
        s.commit()

        def responder(sql, params):
            if "zone_id IN {zones:Array(String)}" in sql and "client_ip IN {ips:Array(String)}" in sql:
                assert params["zones"] == ["zone-aie"]
                assert set(params["ips"]) == {"1.2.3.4", "5.6.7.8"}
                return [("zone-aie", 5)]
            assert params["zone"] == "zone-net"
            assert params["ts_from"] == "2026-12-26 22:00:00" and params["ts_to"] == "2026-12-26 23:40:00"
            # El selector restringe por regla + grupo (parametrizado)
            assert "/wp-login.php" not in sql
            if sql.startswith("SELECT count() FROM siem.events"):
                assert params["s0_paths"] == ["/wp-login.php", "/xmlrpc.php"]
                assert params["g0_0_client_ip"] == "1.2.3.4"
                assert "path IN {s0_paths:Array(String)}" in sql
                assert "client_ip = {g0_0_client_ip:String}" in sql
                return [(1274,)]
            if "GROUP BY client_ip" in sql:
                return [("1.2.3.4", 900), ("5.6.7.8", 374)]
            if "GROUP BY asn" in sql:
                return [(9009, "M247", 2, 1274)]
            if "GROUP BY path" in sql:
                return [("/wp-login.php", 1000), ("/xmlrpc.php", 274)]
            if "GROUP BY user_agent" in sql:
                return [("ARTEX-Scanner/1.2", 900), ("Go-http-client/2.0", 374)]
            if "GROUP BY method" in sql:
                return [("POST", 1200), ("GET", 74)]
            if "GROUP BY action" in sql:
                return [("block", 1270), ("managed_challenge", 4)]
            if "GROUP BY country" in sql:
                return [("XX", 24), ("RU", 12)]
            raise AssertionError(sql)

        ch = FakeCH(responder)
        ctx = correlation.build_campaign_context("cmp-20261226-a3f", session=s, ch=ch)
        assert list(ctx.keys()) == [
            "campaign_id", "zone", "tenant", "window", "events", "unique_ips", "top_asns",
            "ips_type", "paths", "user_agents", "methods", "waf_actions", "ioc_matches",
            "geo", "related_events_same_tenant_other_zones",
        ]
        assert ctx["campaign_id"] == "cmp-20261226-a3f"
        assert ctx["zone"] == "alexmilla.net" and ctx["tenant"] == "alex-proyectos"
        assert ctx["window"] == "2026-12-26 22:00 -> 2026-12-26 23:40 UTC"
        assert ctx["events"] == 1274 and ctx["unique_ips"] == 2
        assert ctx["top_asns"] == [{"asn": "AS9009", "name": "M247", "ips": 2}]
        assert ctx["ips_type"] == "single_asn"
        assert ctx["paths"] == ["/wp-login.php", "/xmlrpc.php"]
        assert ctx["user_agents"] == ["ARTEX-Scanner/1.2", "Go-http-client/2.0"]
        assert ctx["methods"] == ["POST", "GET"]
        assert ctx["waf_actions"] == {"block": 1270, "managed_challenge": 4}
        assert ctx["ioc_matches"] == ["ip:5.6.7.8", "path:/xmlrpc.php", "ua:ARTEX"]
        assert ctx["geo"] == {"XX": 24, "RU": 12}
        assert ctx["related_events_same_tenant_other_zones"] == [{"zone_id": "zone-aie", "events": 5}]


def test_build_campaign_context_sin_selector_usa_zona_y_ventana(tmp_path):
    eng = make_db(tmp_path)
    t0 = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)
    with Session(eng) as s:
        tenant = Tenant(name="t")
        s.add(tenant)
        s.flush()
        s.add(Zone(cf_zone_id="zone-1", domain="d.example", tenant_id=tenant.id, active=True))
        s.add(Campaign(id="cmp-old", zone_id="zone-1", started_at=t0, ended_at=t0 + timedelta(minutes=5),
                       event_count=3, status="new", severity="media"))
        s.commit()

        def responder(sql, params):
            assert "s0_paths" not in params and " OR " not in sql  # sin selector
            if sql.startswith("SELECT count()"): return [(3,)]
            if "GROUP BY client_ip" in sql: return [("1.1.1.1", 3)]
            if "GROUP BY asn" in sql: return []
            if "GROUP BY path" in sql: return [("/x", 3)]
            if "GROUP BY user_agent" in sql: return [("UA", 3)]
            if "GROUP BY method" in sql: return []
            if "GROUP BY action" in sql: return [("block", 3)]
            if "GROUP BY country" in sql: return [("XX", 3)]
            raise AssertionError(sql)

        ctx = correlation.build_campaign_context("cmp-old", session=s, ch=FakeCH(responder))
        assert ctx["events"] == 3 and ctx["unique_ips"] == 1 and ctx["ips_type"] == "single_ip"
        assert ctx["top_asns"] == [] and ctx["ioc_matches"] == []
        assert ctx["related_events_same_tenant_other_zones"] == []
        with pytest.raises(ValueError, match="no encontrada"):
            correlation.build_campaign_context("no-existe", session=s, ch=FakeCH(responder))


# --------------------------------------------------------------------------- migración 1


def test_migracion_1_sobre_bd_antigua_conserva_datos(tmp_path):
    db = tmp_path / "old.db"
    eng = create_engine(f"sqlite:///{db.as_posix()}")
    with eng.begin() as conn:
        conn.exec_driver_sql(
            "CREATE TABLE campaign (id VARCHAR PRIMARY KEY, zone_id VARCHAR, started_at DATETIME, "
            "ended_at DATETIME, event_count INTEGER, status VARCHAR, severity VARCHAR)"
        )
        conn.exec_driver_sql(
            "INSERT INTO campaign VALUES ('cmp-old', 'zone-net', '2026-12-27 10:00:00', "
            "'2026-12-27 11:00:00', 5, 'new', 'media')"
        )
    cols = {c["name"] for c in inspect(eng).get_columns("campaign")}
    assert "dedupe_key" not in cols

    applied = migrations.apply_migrations(eng)
    assert applied == [1, 2, 3, 4, 5, 6, 7, 8]
    assert migrations.schema_version(eng) == 8
    cols = {c["name"] for c in inspect(eng).get_columns("campaign")}
    assert {
        "rule_id", "rule_name", "selector", "dedupe_key", "created_at",
        "triage_priority", "triage_one_liner", "triaged_at",
    } <= cols
    assert "aiquery" in set(inspect(eng).get_table_names())
    # Los datos existentes se conservan y las columnas nuevas quedan a NULL
    with eng.connect() as conn:
        row = conn.exec_driver_sql("SELECT id, event_count, dedupe_key FROM campaign").one()
    assert tuple(row) == ("cmp-old", 5, None)
    # Idempotente
    assert migrations.apply_migrations(eng) == []

    # El índice de dedupe es UNIQUE
    with pytest.raises(IntegrityError):
        with eng.begin() as conn:
            conn.exec_driver_sql(
                "INSERT INTO campaign (id, zone_id, started_at, event_count, status, dedupe_key) "
                "VALUES ('a', 'z', '2026-12-27 10:00:00', 1, 'new', 'dup')"
            )
            conn.exec_driver_sql(
                "INSERT INTO campaign (id, zone_id, started_at, event_count, status, dedupe_key) "
                "VALUES ('b', 'z', '2026-12-27 10:00:00', 1, 'new', 'dup')"
            )


def test_derive_attack_routes_ordena_paths_por_primera_aparicion_y_limita():
    raw = [
        {"datetime": "2026-12-26T22:02:00Z", "ip": "9.9.9.9", "path": "/b", "asn": 1, "asn_name": "X", "country": "US"},
        {"datetime": "2026-12-26T22:00:00Z", "ip": "1.2.3.4", "path": "/a", "asn": 9009, "asn_name": "M247", "country": "RU"},
        {"datetime": "2026-12-26T22:01:00Z", "ip": "1.2.3.4", "path": "/b", "asn": 9009, "asn_name": "M247", "country": "RU"},
        {"datetime": "2026-12-26T22:03:00Z", "ip": "1.2.3.4", "path": "/a", "asn": 9009, "asn_name": "M247", "country": "RU"},
        {"datetime": "2026-12-26T22:04:00Z", "ip": "1.2.3.4", "path": "", "asn": 9009, "asn_name": "M247", "country": "RU"},
        {"datetime": "2026-12-26T22:05:00Z", "ip": "5.6.7.8", "path": "/only-one", "asn": 2, "asn_name": "Y", "country": "NL"},
    ]
    routes = correlation.derive_attack_routes(raw, limit_ips=10, limit_steps=12)
    # Ordenadas por nº de eventos (1.2.3.4 tiene 4, 9.9.9.9 y 5.6.7.8 uno cada una)
    assert routes[0]["ip"] == "1.2.3.4" and routes[0]["events"] == 4
    assert routes[0]["asn"] == 9009 and routes[0]["country"] == "RU"
    assert [s["path"] for s in routes[0]["steps"]] == ["/a", "/b"]  # /a se repite pero va primero
    assert routes[0]["steps"][0]["count"] == 2 and routes[0]["steps"][0]["first_seen"] == "2026-12-26T22:00:00Z"
    assert routes[0]["steps_total"] == 2
    # Límites
    assert correlation.derive_attack_routes(raw, limit_ips=1)[0]["ip"] == "1.2.3.4"
    assert len(correlation.derive_attack_routes(raw, limit_ips=1)[0]["steps"]) >= 1
    # Sin eventos o sin paths
    assert correlation.derive_attack_routes([]) == []
    assert correlation.derive_attack_routes(None) == []
    only_empty = [{"datetime": "2026-12-26T22:00:00Z", "ip": "1.2.3.4", "path": ""}]
    assert correlation.derive_attack_routes(only_empty) == []


def test_ensure_schema_en_bd_nueva_aplica_migracion_y_crea_indice_unico(tmp_path):
    eng = create_engine(f"sqlite:///{(tmp_path / 'fresh.db').as_posix()}")
    applied = migrations.ensure_schema(eng)
    assert applied == [1, 2, 3, 4, 5, 6, 7, 8]
    assert migrations.schema_version(eng) == 8
    indexes = {idx["name"]: idx for idx in inspect(eng).get_indexes("campaign")}
    assert "ix_campaign_dedupe_key" in indexes and indexes["ix_campaign_dedupe_key"]["unique"]
    assert migrations.ensure_schema(eng) == []
