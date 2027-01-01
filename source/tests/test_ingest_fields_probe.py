"""Tests de la matriz de disponibilidad y del sondeo de campos (fase 0)."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from ingest import cf_poller
from ingest.fields import (
    FW_BASE_FIELDS,
    FW_CANDIDATE_FIELDS,
    HTTP_CANDIDATE_DIMENSIONS,
    build_availability,
    cursor_supported,
    http_dimensions,
    http_time_field,
    load_availability,
    write_availability,
    zone_fields,
)
from ingest.probe import classify_error, probe_all, probe_zone, summary_lines


def test_load_matriz_ausente_invalida_y_valida(tmp_path):
    missing = tmp_path / "no-existe.yaml"
    data, warns = load_availability(missing)
    assert data["zones"] == [] and warns and "Sin matriz" in warns[0]

    bad = tmp_path / "bad.yaml"
    bad.write_text(": [no: yaml", encoding="utf-8")
    data, warns = load_availability(bad)
    assert data["zones"] == [] and warns and "ilegible" in warns[0]

    good = tmp_path / "field_availability.yaml"
    matrix = build_availability([{
        "zone_id": "z1", "domain": "uno.test",
        "fields": {"clientRequestHTTPHost": "ok", "clientRequestQuery": "empty",
                   "clientRequestHTTPMethodName": "denied",
                   "clientRequestRefererQuery": "ok", "clientRequestHTTPProtocol": "unknown_field",
                   "description": "ok", "sampleInterval": "empty"},
        "http_requests_adaptive_groups": {"host": "ok", "method": "empty", "path": "denied"},
    }], generated_at=datetime(2027, 1, 1, tzinfo=timezone.utc))
    write_availability(matrix, good)
    text = good.read_text(encoding="utf-8")
    assert "NO EDITAR A MANO" in text and "generated_at" in text and "z1" in text
    loaded, warns2 = load_availability(good)
    assert warns2 == [] and loaded["zones"][0]["domain"] == "uno.test"

    fields, has = zone_fields(loaded, "z1", "uno.test")
    assert has is True
    assert set(FW_BASE_FIELDS) <= set(fields)
    assert "clientRequestHTTPHost" in fields and "clientRequestQuery" in fields
    assert "description" in fields and "sampleInterval" in fields
    assert "clientRequestHTTPMethodName" not in fields  # denied
    assert "clientRequestHTTPProtocol" not in fields  # unknown_field
    dims = http_dimensions(loaded, "z1")
    assert dims["host"] and dims["method"] and not dims["path"] and not dims["country"]
    fields2, has2 = zone_fields(loaded, "z-otra", "otra.test")
    assert has2 is False and fields2 == tuple(FW_BASE_FIELDS)


class StubProbeApi:
    """API GraphQL falsa: campos denegados/desconocidos, valores vacíos y ok."""

    def __init__(self) -> None:
        self.zones = [{"id": "z1", "name": "uno.test"}, {"id": "z2", "name": "dos.test"}]
        self.queries: list[str] = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def list_zones(self):
        return list(self.zones)

    def _post_graphql(self, query: str, variables: dict):
        self.queries.append(query)
        is_http = "httpRequestsAdaptiveGroups" in query
        if is_http:
            fields = [f for f in HTTP_CANDIDATE_DIMENSIONS.values() if f in query]
            if "clientRequestPath" in fields:
                raise cf_poller.CloudflareApiError("GraphQL: not authorized to access dimension")
            row = {"count": 5}
            for f, val in zip(
                ("clientRequestHTTPHost", "clientRequestHTTPMethodName", "edgeResponseStatus", "clientCountryName"),
                ("www.uno.test", "GET", 0, "NL"),
            ):
                if f in fields:
                    row[f] = val
            rows = [row]
        else:
            canonical = FW_BASE_FIELDS + FW_CANDIDATE_FIELDS
            fields = [f for f in canonical if re.search(rf"\b{re.escape(f)}\b", query)]
            if "botScore" in fields or variables.get("zone") == "z2":
                raise cf_poller.CloudflareApiError("GraphQL: not authorized to access this field")
            if "wafAttackScore" in fields:
                raise cf_poller.CloudflareApiError("GraphQL: unknown field wafAttackScore")
            row = {"datetime": "2027-01-01T00:00:00Z"}
            for f in fields:
                if f in ("clientRequestQuery", "botScore", "wafAttackScore"):
                    continue
                if f == "clientRefererQuery":
                    row[f] = ""
                elif f == "sampleInterval":
                    row[f] = 1
                else:
                    row[f] = "valor" if not f.startswith("edge") else 200
            rows = [row]
        return {"viewer": {"zones": [{"httpRequestsAdaptiveGroups" if is_http else "firewallEventsAdaptive": rows}]}}


def test_classify_error_y_probe_clasifica_ok_empty_denied_unknown():
    assert classify_error("unknown field 'x'") == "unknown_field"
    assert classify_error("not authorized to access field") == "denied"
    assert classify_error("rate limited") == "error"
    api = StubProbeApi()
    entry = probe_zone(api, api.zones[0], now=datetime(2027, 1, 1, 6, 0, tzinfo=timezone.utc))
    assert entry["zone_id"] == "z1" and entry["domain"] == "uno.test"
    fields = entry["fields"]
    assert fields["clientRequestHTTPHost"] == "ok"
    assert fields["clientRequestQuery"] == "empty"
    assert fields["clientRefererQuery"] == "empty"
    assert fields["botScore"] == "denied"
    assert fields["wafAttackScore"] == "unknown_field"
    assert all(v in ("ok", "empty", "denied", "unknown_field", "error") for v in fields.values())
    # El grupo que contenía botScore se aisló campo a campo: el resto sigue ok.
    assert fields["clientRequestHTTPMethodName"] == "ok"
    assert fields["edgeResponseStatus"] == "ok"
    http = entry["http_requests_adaptive_groups"]
    assert http["host"] == "ok" and http["method"] == "ok" and http["country"] == "ok"
    assert http["status"] == "empty" and http["path"] == "denied"
    # Ninguna salida incluye valores de eventos (solo estados).
    text = repr(entry) + "\n".join(summary_lines(build_availability([entry])))
    assert "valor" not in text and "www.uno.test" not in text and "203.0.113" not in text


def test_probe_all_filtra_por_zona_y_clasifica_error_api(monkeypatch, tmp_path):
    api = StubProbeApi()
    from ingest import probe as probe_mod

    real = probe_mod._call

    def fail_for_z2(api_, query, variables):
        if variables.get("zone") == "z2":
            return None, "error", "GraphQL: rate limit"
        return real(api_, query, variables)

    monkeypatch.setattr(probe_mod, "_call", fail_for_z2)
    matrix = probe_all(api, now=datetime(2027, 1, 1, 6, 0, tzinfo=timezone.utc))
    assert [z["zone_id"] for z in matrix["zones"]] == ["z1", "z2"]
    assert matrix["zones"][1]["fields"]["clientRequestHTTPHost"] == "error"
    filtered = probe_all(api, now=datetime(2027, 1, 1, 6, 0, tzinfo=timezone.utc), zone_filter="dos.test")
    assert [z["zone_id"] for z in filtered["zones"]] == ["z2"]
    with pytest.raises(ValueError):
        probe_all(api, zone_filter="no-existe.test")


def test_probe_capacidades_cursor_y_dimension_temporal_con_fallback_datetimehour():
    class CapStub(StubProbeApi):
        def __init__(self, *, cursor_ok: bool) -> None:
            super().__init__()
            self.cursor_ok = cursor_ok

        def _post_graphql(self, query: str, variables: dict):
            if "rayName_gt" in query:
                if self.cursor_ok:
                    return {"viewer": {"zones": [{"firewallEventsAdaptive": [
                        {"datetime": "2027-01-01T00:00:00Z", "rayName": "r1"},
                    ]}]}}
                raise cf_poller.CloudflareApiError("GraphQL: custom rejection no catalogado")
            if "httpRequestsAdaptiveGroups" in query:
                if "datetimeHour" in query:
                    return {"viewer": {"zones": [{"httpRequestsAdaptiveGroups": [
                        {"count": 1, "datetimeHour": "2027-01-01T00:00:00Z"},
                    ]}]}}
                if re.search(r"\bdatetime\b", query):
                    raise cf_poller.CloudflareApiError("GraphQL: not authorized to use datetime")
            return super()._post_graphql(query, variables)

    now = datetime(2027, 1, 1, 6, 0, tzinfo=timezone.utc)
    bad = CapStub(cursor_ok=False)
    entry = probe_zone(bad, bad.zones[0], now=now)
    caps = entry["capabilities"]
    assert caps["firewall_cursor_rayName_gt"] == "error"  # rechazo no catalogado -> no confirmado
    assert caps["http_time"]["datetime"] == "denied"
    assert caps["http_time"]["datetimeHour"] == "ok"
    matrix = build_availability([entry])
    assert cursor_supported(matrix, "z1") is False
    assert http_time_field(matrix, "z1") == "datetimeHour"
    assert "capability.firewall_cursor_rayName_gt" in "\n".join(summary_lines(matrix))

    good = CapStub(cursor_ok=True)
    entry2 = probe_zone(good, good.zones[0], now=now)
    assert entry2["capabilities"]["firewall_cursor_rayName_gt"] == "ok"
    matrix2 = build_availability([entry2])
    assert cursor_supported(matrix2, "z1") is True
    # Sin capacidades confirmadas no se asume soporte
    sin = build_availability([{"zone_id": "z1", "domain": "uno.test"}])
    assert cursor_supported(sin, "z1") is False
    assert http_time_field(sin, "z1") == ""


def test_main_probe_fields_no_crea_sqlite_ni_checkpoints(monkeypatch, tmp_path):
    api = StubProbeApi()
    out = tmp_path / "config" / "field_availability.yaml"
    db_path = tmp_path / "no-crear.db"
    monkeypatch.setenv("CF_API_TOKEN", "token-de-prueba")
    monkeypatch.setenv("SIEM_FIELD_AVAILABILITY_PATH", str(out))
    monkeypatch.setenv("SQLITE_PATH", str(db_path))
    monkeypatch.setenv("SIEM_ENV_FILE", str(tmp_path / "no.env"))
    monkeypatch.setattr(cf_poller, "CloudflareApi", lambda token: api)
    # CloudflareApi se usa como context manager; StubProbeApi implementa __enter__/__exit__.
    rc = cf_poller.main(["--probe-fields", "--zone", "uno.test"])
    assert rc == 0
    assert out.is_file() and "uno.test" in out.read_text(encoding="utf-8")
    assert not db_path.exists()  # ni SQLite ni por tanto checkpoints
