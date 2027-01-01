"""Tests del motor de detección: reglas YAML, SQL parametrizado, whitelist y run_rules."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from detection import engine

RULES_DIR = Path(__file__).resolve().parent.parent / "config" / "rules"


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


def raw_rule(**overrides):
    rule = {
        "id": "test-rule",
        "name": "Regla de prueba",
        "severity": "alta",
        "tags": ["test"],
        "detection": {
            "stream": "firewall",
            "where": {"path_in": ["/wp-login.php", "/xmlrpc.php"]},
            "group_by": ["client_ip", "zone_id"],
            "window_minutes": 5,
            "min_events": 50,
        },
    }
    rule.update(overrides)
    return rule


# --------------------------------------------------------------------------- carga y validación


def test_load_rules_reales_de_config():
    rules = engine.load_rules(RULES_DIR)
    ids = [r.id for r in rules]
    assert "wp-login-bruteforce" in ids and "wp-login-bruteforce-alta" in ids
    assert "artex-scanner-ua" in ids and "sensitive-path-probe" in ids
    # La regla deshabilitada no se carga
    assert "malicious-bot-post" not in ids
    artex = next(r for r in rules if r.id == "artex-scanner-ua")
    assert artex.severity == "alta" and artex.group_by == ["zone_id"] and artex.min_events == 1
    wp = next(r for r in rules if r.id == "wp-login-bruteforce")
    assert wp.severity == "media" and wp.group_by == ["client_ip", "zone_id"]
    assert wp.window_minutes == 5 and wp.min_events == 50
    for rule in rules:
        assert rule.severity in engine.SEVERITIES
        assert "zone_id" in rule.group_by


@pytest.mark.parametrize(
    "mutate, expected",
    [
        (lambda r: r.update({"id": "Mayusculas!"}), "id no válido"),
        (lambda r: r.update({"severity": "critica-max"}), "severity no válida"),
        (lambda r: r["detection"].update({"stream": "http"}), "stream no soportado"),
        (lambda r: r["detection"].pop("detection") if False else r["detection"].update({"where": {}}), "where"),
        (lambda r: r["detection"]["where"].update({"client_ip": "1.2.3.4"}), "operadores no permitidos"),
        (lambda r: r["detection"]["where"].update({"ua_regex": "(sin cerrar"}), "no compila"),
        (lambda r: r["detection"]["where"].update({"path_in": []}), "lista no vacía"),
        (lambda r: r["detection"].update({"group_by": ["client_ip"]}), "zone_id"),
        (lambda r: r["detection"].update({"group_by": ["client_ip; DROP TABLE x", "zone_id"]}), "columna no permitida"),
        (lambda r: r["detection"].update({"window_minutes": 0}), "fuera de rango"),
        (lambda r: r["detection"].update({"min_events": -5}), "fuera de rango"),
        (lambda r: r["detection"].update({"min_events": "muchos"}), "entero"),
    ],
)
def test_validate_rule_rechaza_reglas_invalidas(mutate, expected):
    rule = raw_rule()
    mutate(rule)
    with pytest.raises(engine.RuleError, match=expected):
        engine.validate_rule(rule, "test.yaml")


def test_load_rules_errores_de_fichero_y_duplicados(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("- id: x\n  name: x\n", encoding="utf-8")
    with pytest.raises(engine.RuleError):
        engine.load_rules(tmp_path)
    bad.unlink()

    dup = tmp_path / "dup.yaml"
    import yaml

    dup.write_text(yaml.safe_dump([raw_rule(), raw_rule()]), encoding="utf-8")
    with pytest.raises(engine.RuleError, match="duplicado"):
        engine.load_rules(tmp_path)

    dup.unlink()
    (tmp_path / "list.yaml").write_text("id: no-es-lista\n", encoding="utf-8")
    with pytest.raises(engine.RuleError, match="lista de reglas"):
        engine.load_rules(tmp_path)

    with pytest.raises(engine.RuleError, match="No existe"):
        engine.load_rules(tmp_path / "no-existe")


def test_parse_whitelist():
    wl = engine.parse_whitelist(None)
    assert wl == {"ips": [], "ua_regex": [], "paths": []}
    wl = engine.parse_whitelist({
        "exclude_ips": ["203.0.113.10", " "],
        "exclude_ua_regex": ["(?i)wordpress/.*cron"],
        "exclude_paths": ["/wp-cron.php"],
    })
    assert wl["ips"] == ["203.0.113.10"]
    assert wl["ua_regex"] == ["(?i)wordpress/.*cron"]
    assert wl["paths"] == ["/wp-cron.php"]
    with pytest.raises(engine.RuleError, match="regex no válida"):
        engine.parse_whitelist({"exclude_ua_regex": ["(mal"]})
    with pytest.raises(engine.RuleError, match="debe ser una lista"):
        engine.parse_whitelist({"exclude_ips": "1.2.3.4"})


# --------------------------------------------------------------------------- SQL


def test_build_query_parametrizado_con_ventana_y_whitelist():
    rule = engine.validate_rule(raw_rule())
    since = datetime(2026, 12, 26, 6, 0, 0, tzinfo=timezone.utc)
    until = datetime(2026, 12, 27, 8, 0, 0, tzinfo=timezone.utc)
    wl = {"ips": ["203.0.113.10"], "ua_regex": ["(?i)wordpress/.*cron"], "paths": ["/wp-cron.php"]}
    sql, params = engine.build_query(rule, since, until, whitelist=wl)

    assert "FROM siem.events" in sql
    assert "toStartOfInterval(datetime, INTERVAL 5 MINUTE)" in sql
    assert "GROUP BY client_ip, zone_id, bucket" in sql
    assert "HAVING n >= 50" in sql
    assert "datetime >= {ts_from:DateTime64(3,'UTC')}" in sql
    assert "datetime < {ts_to:DateTime64(3,'UTC')}" in sql
    # Condiciones de la regla y whitelist parametrizadas (nada de literales del YAML)
    assert "path IN {r_paths:Array(String)}" in sql
    assert "/wp-login.php" not in sql
    assert "client_ip NOT IN {wl_ips:Array(String)}" in sql
    assert "NOT match(user_agent, {wl_ua_0:String})" in sql
    assert "path NOT IN {wl_paths:Array(String)}" in sql
    assert params["r_paths"] == ["/wp-login.php", "/xmlrpc.php"]
    assert params["wl_ips"] == ["203.0.113.10"]
    assert params["wl_ua_0"] == "(?i)wordpress/.*cron"
    assert params["wl_paths"] == ["/wp-cron.php"]
    assert params["ts_from"] == "2026-12-26 06:00:00"
    assert params["ts_to"] == "2026-12-27 08:00:00"

    # Sin whitelist no se añaden cláusulas wl_*
    sql2, params2 = engine.build_query(rule, since, until)
    assert "wl_" not in sql2 and "wl_" not in " ".join(params2)


def test_build_query_regex_y_listas():
    raw = raw_rule()
    raw["detection"]["where"] = {
        "ua_regex": "(?i)(artex|nuclei)",
        "action_in": ["block", "managed_challenge"],
        "method_in": ["POST"],
        "country_in": ["RU", "XX"],
    }
    raw["detection"]["group_by"] = ["zone_id", "asn"]
    sql, params = engine.build_query(engine.validate_rule(raw), datetime(2026, 1, 1, tzinfo=timezone.utc),
                                     datetime(2026, 1, 1, 1, tzinfo=timezone.utc))
    assert "match(user_agent, {r_ua_re:String})" in sql
    assert "match(path, {r_path_re:String})" not in sql
    assert "action IN {r_actions:Array(String)}" in sql
    assert "method IN {r_methods:Array(String)}" in sql
    assert "country IN {r_countries:Array(String)}" in sql
    assert "GROUP BY zone_id, asn, bucket" in sql
    assert params["r_ua_re"] == "(?i)(artex|nuclei)"
    assert params["r_actions"] == ["block", "managed_challenge"]


# --------------------------------------------------------------------------- run_rules


def test_run_rules_convierte_filas_en_detecciones():
    rule = engine.validate_rule(raw_rule())
    bucket = datetime(2026, 12, 27, 10, 0, 0)
    first = datetime(2026, 12, 27, 10, 0, 5)
    last = datetime(2026, 12, 27, 10, 4, 50)

    def responder(sql, params):
        assert params["r_paths"] == ["/wp-login.php", "/xmlrpc.php"]
        return [("1.2.3.4", "zone-net", bucket, 120, first, last, 7)]

    ch = FakeCH(responder)
    since = datetime(2026, 12, 26, 6, 0, tzinfo=timezone.utc)
    until = datetime(2026, 12, 27, 8, 0, tzinfo=timezone.utc)
    detections, errors = engine.run_rules(ch, [rule], since, until)

    assert errors == []
    assert len(detections) == 1
    det = detections[0]
    assert det.rule_id == "test-rule" and det.rule_name == "Regla de prueba"
    assert det.severity == "alta" and det.zone_id == "zone-net" and det.tenant_id == 7
    assert det.group_values == {"client_ip": "1.2.3.4", "zone_id": "zone-net"}
    assert det.group_key == "client_ip=1.2.3.4;zone_id=zone-net"
    assert det.count == 120 and det.window_minutes == 5
    assert det.first_seen.tzinfo is not None
    assert det.first_seen == first.replace(tzinfo=timezone.utc)
    assert det.last_seen == last.replace(tzinfo=timezone.utc)
    assert det.as_dict()["count"] == 120


def test_run_rules_asn_numerico_e_aislamiento_de_errores():
    good = engine.validate_rule(raw_rule(id="good-rule", detection={
        "stream": "firewall", "where": {"ua_regex": "artex"},
        "group_by": ["zone_id", "asn"], "window_minutes": 60, "min_events": 1,
    }))
    bad = engine.validate_rule(raw_rule(id="bad-rule"))
    t = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)

    def responder(sql, params):
        if params.get("r_ua_re") == "artex":
            return [("zone-aie", 9009, t, 3, t, t, 2), ("zone-aie", 0, t, 1, t, t, 2)]
        return RuntimeError("ClickHouse caído")

    ch = FakeCH(responder)
    detections, errors = engine.run_rules(ch, [bad, good], t - timedelta(hours=1), t)
    assert len(detections) == 2
    assert detections[0].group_values == {"zone_id": "zone-aie", "asn": 9009}
    assert detections[1].group_values == {"zone_id": "zone-aie", "asn": 0}
    assert len(errors) == 1 and errors[0].startswith("bad-rule:")


def test_run_rules_sin_detecciones():
    ch = FakeCH(lambda sql, params: [])
    rule = engine.validate_rule(raw_rule())
    t = datetime(2026, 12, 27, tzinfo=timezone.utc)
    detections, errors = engine.run_rules(ch, [rule], t - timedelta(hours=1), t)
    assert detections == [] and errors == []


def _raw_rule_with(where: dict) -> dict:
    raw = raw_rule()
    raw["detection"]["where"] = where
    return raw


def test_regla_wp_user_enumeration_usa_path_category_y_query_keys():
    from pathlib import Path as _Path
    from ingest import derive

    rules = {r.id: r for r in engine.load_rules(_Path(__file__).resolve().parents[1] / "config" / "rules")}
    rule = rules["wp-user-enumeration"]
    assert rule.where == {"path_category_in": ["wp-enumeration"]}
    # ?author= se clasifica como wp-enumeration con path SIN query
    path = derive.clean_path("/")
    keys = derive.redact_query("author=12")[2]
    assert path == "/" and derive.classify_path(derive.normalize_path(path), keys) == "wp-enumeration"
    t = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)
    sql, params = engine.build_query(rule, t, t + timedelta(hours=1))
    assert "path_category IN {r_categories:Array(String)}" in sql
    assert params["r_categories"] == ["wp-enumeration"]

    sample_rule = engine.validate_rule(_raw_rule_with({"query_key_in": ["author"]}))
    sql2, params2 = engine.build_query(sample_rule, t, t + timedelta(hours=1))
    assert "hasAny(query_keys, {r_query_keys:Array(String)})" in sql2
    assert params2["r_query_keys"] == ["author"]


def test_path_in_exacto_sigue_coincidiendo_aunque_haya_query():
    from ingest.cf_poller import EVENTS_COLUMNS, normalize
    from tests.conftest import make_event, utc

    ev = make_event(utc(2026, 12, 27, 10), path="/wp-login.php", clientRequestQuery="token=secreto&redirect=/x")
    row = dict(zip(EVENTS_COLUMNS, normalize(ev, 1, "zone-net")))
    assert row["path"] == "/wp-login.php"  # SIN query: path_in exacto sigue funcionando
    assert row["query_redacted"] == "redirect=%2Fx&token=REDACTED"
    assert "secreto" not in row["query_redacted"]
    t = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)
    rule = engine.validate_rule(_raw_rule_with({"path_in": ["/wp-login.php"]}))
    sql, params = engine.build_query(rule, t, t + timedelta(hours=1))
    assert "path IN {r_paths:Array(String)}" in sql and params["r_paths"] == ["/wp-login.php"]
