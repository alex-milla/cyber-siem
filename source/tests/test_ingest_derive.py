"""Tests de los derivados puros de ingesta v2 (sin red ni BD)."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from ingest import derive


def test_redact_query_oculta_secretos_y_es_estable():
    raw = "z=9&token=abc123&foo=bar&B=2&password=super-secreta&author=1&api-key=xyz&long=" + "x" * 200
    red, h1, keys = derive.redact_query(raw)
    assert "abc123" not in red and "super-secreta" not in red and "xyz" not in red
    assert "token=REDACTED" in red and "password=REDACTED" in red and "api-key=REDACTED" in red
    assert "foo=bar" in red and "long=" + "x" * 120 in red and "x" * 121 not in red
    assert h1 == derive.redact_query("password=super-secreta&author=1&B=2&foo=bar&token=abc123&z=9&api-key=xyz&long=" + "x" * 200)[1]
    assert "api-key" in keys and keys[0].lower() == "api-key"
    assert keys == sorted(keys, key=lambda x: x.lower())
    assert derive.redact_query("") == ("", "", [])
    assert derive.redact_query("?csrf=abc&session=def&signature=ghi&jwt=j&code=c&secret=s")[0].count("REDACTED") >= 6


def test_normalize_path_doble_codificacion_ids_y_uuid():
    assert derive.clean_path("//wp-login.php/?x=1") == "/wp-login.php"
    assert derive.normalize_path("/users/123/550e8400-e29b-41d4-a716-446655440000") == "/users/{id}/{uuid}"
    assert derive.clean_path("/%2577p-content//plugins//x/") == "/wp-content/plugins/x"
    # %252e -> %2e -> . (varias pasadas)
    assert derive.clean_path("/%252e%252e/etc/passwd") == "/../etc/passwd"
    assert derive.normalize_path("/") == "/"
    assert derive.clean_path("") == ""


def test_classify_path_categorias_y_enumeracion_author():
    assert derive.classify_path("/wp-login.php", []) == "wp-login"
    assert derive.classify_path("/xmlrpc.php", []) == "wp-xmlrpc"
    assert derive.classify_path("/wp-admin/options.php", []) == "wp-admin"
    assert derive.classify_path("/", ["author"]) == "wp-enumeration"
    assert derive.classify_path("/wp-json/wp/v2/users", []) == "wp-enumeration"
    assert derive.classify_path("/.env", []) == "env-file"
    assert derive.classify_path("/.git/config", []) == "git"
    assert derive.classify_path("/.aws/credentials", []) == "aws-credentials"
    assert derive.classify_path("/backup.sql.gz", []) == "backup"
    assert derive.classify_path("/phpmyadmin/index.php", []) == "phpmyadmin"
    assert derive.classify_path("/admin/login", []) == "admin-panel"
    assert derive.classify_path("/api/v1/users", []) == "api"
    assert derive.classify_path("/uploads/x.php", []) == "upload"
    assert derive.classify_path("/c99.php", []) == "webshell-probe"
    assert derive.classify_path("/normal", []) == "other"


def test_payload_flags_conservadoras():
    assert "sqli" in derive.payload_flags("/x", "id=1%20UNION%20SELECT%201")
    assert "xss" in derive.payload_flags("/", "q=%3Cscript%3Ealert(1)")
    assert "traversal" in derive.payload_flags("/a/../b", "")
    assert "lfi" in derive.payload_flags("/", "file=php://filter")
    assert "ssrf" in derive.payload_flags("/", "url=http://169.254.169.254/")
    assert "cmd" in derive.payload_flags("/", "x=%3Bid")
    assert "xxe" in derive.payload_flags("/", "x=%3C!ENTITY")
    assert derive.payload_flags("/normal", "page=2") == []


def test_classify_ua_familias_y_herramientas():
    assert derive.classify_ua("") == ("empty", "")
    assert derive.classify_ua("ARTEX-Scanner/1.2") == ("scanner", "artex")
    assert derive.classify_ua("python-requests/2.32") == ("python", "")
    assert derive.classify_ua("Go-http-client/2.0") == ("go", "")
    assert derive.classify_ua("curl/8.5") == ("curl", "")
    assert derive.classify_ua("WordPress/6.5; https://example.test") == ("bot", "")
    assert derive.classify_ua("Mozilla/5.0 Chrome/131 Safari/537.36")[0] == "browser"
    assert derive.classify_ua("nuclei/3.0") == ("scanner", "nuclei")


def test_ip_prefix_hash_y_country():
    assert derive.ip_prefix("93.123.109.165") == "93.123.109.0/24"
    assert derive.ip_prefix("2001:db8:1234:5678::1") == "2001:db8:1234:5678::/64"
    assert derive.ip_prefix("no-es-ip") == ""
    dt = datetime(2027, 1, 1, 0, 0, tzinfo=timezone.utc)
    h1 = derive.event_hash("z", dt, "203.0.113.10", "h", "/x", "qh", "block", "r")
    h2 = derive.event_hash("z", "2027-01-01T00:00:00Z", "203.0.113.10", "h", "/x", "qh", "block", "r")
    assert h1 == h2 and len(h1) == 40
    assert h1 != derive.event_hash("z", dt, "203.0.113.10", "h", "/y", "qh", "block", "r")
    assert derive.normalize_country("NL") == ("NL", "")
    assert derive.normalize_country("Netherlands") == ("NL", "")
    assert derive.normalize_country("esp") == ("ES", "")
    assert derive.normalize_country("España") == ("ES", "")
    code, raw = derive.normalize_country("Atlantis")
    assert code == "XX" and raw == "Atlantis"


def test_golden_events_fixture_valido_y_sin_secretos():
    path = Path(__file__).parent / "fixtures" / "golden_events.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    events = data["events"]
    scenarios = {e["scenario"] for e in events}
    assert {
        "wp_bruteforce_distributed", "secret_scan_env_git", "wp_author_enumeration",
        "credential_stuffing_post_with_200", "agentic_scanner_artex", "legit_wp_cron",
        "normal_browser",
    } <= scenarios
    required = {"tenant_id", "zone_id", "datetime", "client_ip", "path", "host", "event_hash",
                "path_category", "ua_family", "query_redacted"}
    for ev in events:
        assert required <= set(ev)
        assert ev["path"].find("?") == -1  # path SIN query
        assert "password=" not in ev["query_redacted"] or "REDACTED" in ev["query_redacted"]
    assert not any("93.123." in json.dumps(ev) or "password=super" in json.dumps(ev) for ev in events)
