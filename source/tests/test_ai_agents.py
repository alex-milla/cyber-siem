"""Tests de agentes pequeños (v0.0.0.9): chunker, evidencia, extracción troceada, OSINT con
web_search, pipeline, chat append-only y migración 5."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import create_engine, inspect
from sqlmodel import Session, SQLModel, select

from ai import agents, chunker, registry
from ai import router as ai_router
from ai.client import AiProvider, ProviderError
from ai.router import AiError
from ai.schemas import (
    CampaignAnalysis,
    ChatReply,
    ChunkExtraction,
    Indicator,
    OsintFinding,
    OsintReport,
)
from ai.transport import estimate_tokens
from app import migrations
from app.models import (
    AgentArtifact,
    AiAnalysis,
    Campaign,
    CampaignChatMessage,
    LlmProfile,
    LlmTaskConfig,
    Tenant,
    Zone,
)

T0 = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)


class FakeResult:
    def __init__(self, rows):
        self.result_rows = rows


class EvidenceFakeCH:
    """ClickHouse falso para build_campaign_context + build_campaign_evidence + chat."""

    def __init__(self, n_events: int = 25):
        self.n_events = n_events
        self.queries: list[str] = []

    def query(self, sql, parameters=None, **kwargs):
        flat = " ".join(sql.split())
        self.queries.append(flat)
        if "FROM system.parts" in flat:
            return FakeResult([])
        if "GROUP BY zone_id, client_ip" in flat:
            return FakeResult([("zone-aie", "1.2.3.4", 2, T0 - timedelta(days=5), T0 - timedelta(days=5))])
        if "zone_id IN {zones:Array(String)}" in flat and "client_ip IN {ips:Array(String)}" in flat:
            return FakeResult([("zone-aie", 1)])
        if "SELECT uniqExact(client_ip)" in flat:
            return FakeResult([(2,)])
        if flat.startswith("SELECT count() FROM siem.events"):
            return FakeResult([(self.n_events,)])
        if "SELECT client_ip, any(asn) AS asn" in flat and "GROUP BY client_ip" in flat:
            return FakeResult([
                ("1.2.3.4", 9009, "M247", "RU", 15, T0, T0 + timedelta(minutes=1)),
                ("5.6.7.8", 48090, "GOOGLE", "US", 10, T0, T0 + timedelta(minutes=2)),
            ])
        if "GROUP BY client_ip" in flat:
            return FakeResult([("1.2.3.4", 15), ("5.6.7.8", 10)])
        if "GROUP BY asn" in flat:
            return FakeResult([(9009, "M247", 2, self.n_events)])
        if "GROUP BY path" in flat:
            return FakeResult([("/wp-config.php.bak", 20), ("/wp-login.php", 5)])
        if "GROUP BY user_agent" in flat:
            return FakeResult([("Mozilla/5.0 (X11; Linux x86_64)", 15), ("ARTEX/1.0", 10)])
        if "GROUP BY method" in flat:
            return FakeResult([("", self.n_events)])
        if "GROUP BY action" in flat:
            return FakeResult([("block", self.n_events)])
        if "GROUP BY country" in flat:
            return FakeResult([("RU", 15), ("US", 10)])
        if "GROUP BY rule_id" in flat:
            return FakeResult([("sensitive-path-probe", 20), ("9ce4e284ff2a486aaa37d642bff5a079", 5)])
        if "GROUP BY bucket" in flat:
            return FakeResult([(T0, 20), (T0 + timedelta(minutes=1), 5)])
        if "ORDER BY datetime ASC" in flat:
            rows = []
            for i in range(self.n_events):
                rows.append((
                    T0 + timedelta(seconds=i), "1.2.3.4" if i % 2 else "5.6.7.8",
                    9009, "M247", "RU" if i % 2 else "US", "", f"/wp-config.php.{i % 3}",
                    "Mozilla/5.0 (X11; Linux x86_64)" if i % 2 else "ARTEX/1.0",
                    0, "block", "sensitive-path-probe",
                ))
            return FakeResult(rows)
        if "ORDER BY datetime DESC" in flat:
            return FakeResult([
                (T0, "1.2.3.4", 9009, "RU", "", "/wp-config.php.bak", "ARTEX/1.0", "block")
            ])
        raise AssertionError("consulta inesperada en EvidenceFakeCH: " + flat)


class StrideFakeCH(EvidenceFakeCH):
    """Fake con más eventos totales que la muestra para forzar el muestreo equidistribuido (v0.0.0.18)."""

    def __init__(self, total: int = 1500, *, fail_stride: bool = False):
        super().__init__(n_events=25)
        self.total = total
        self.fail_stride = fail_stride
        self.saw_stride = False
        self.saw_head = False

    def query(self, sql, parameters=None, **kwargs):
        flat = " ".join(sql.split())
        if flat.startswith("SELECT count() FROM siem.events"):
            return FakeResult([(self.total,)])
        if "row_number() OVER" in flat:
            self.saw_stride = True
            if self.fail_stride:
                raise RuntimeError("window functions are not supported")
            step = int((parameters or {}).get("step") or 1)
            rows = []
            for i in range(0, self.total, step):
                rows.append((
                    T0 + timedelta(seconds=i), "1.2.3.4" if i % 2 else "5.6.7.8",
                    9009, "M247", "RU" if i % 2 else "US", "", f"/wp-config.php.{i % 3}",
                    "Mozilla/5.0 (X11; Linux x86_64)" if i % 2 else "ARTEX/1.0",
                    0, "block", "sensitive-path-probe",
                ))
            return FakeResult(rows)
        if "ORDER BY datetime ASC" in flat:
            self.saw_head = True
        return super().query(sql, parameters=parameters, **kwargs)


def make_db(tmp_path, *, context_tokens: int = 4096, web_search: bool = True):
    db = tmp_path / "agents.db"
    eng = create_engine(f"sqlite:///{db.as_posix()}")
    SQLModel.metadata.create_all(eng)
    with Session(eng) as s:
        t = Tenant(name="alex-proyectos")
        s.add(t); s.flush()
        s.add(Zone(cf_zone_id="zone-net", domain="alexmilla.net", tenant_id=t.id, active=True))
        s.add(Zone(cf_zone_id="zone-aie", domain="aiexplore.tech", tenant_id=t.id, active=True))
        s.add(Campaign(id="cmp-1", zone_id="zone-net", started_at=T0, ended_at=T0 + timedelta(minutes=5),
                       event_count=25, status="new", severity="media", rule_name="Sondeo de paths"))
        p = LlmProfile(
            name="unsloth-local", provider="custom", api_url="http://10.0.0.198:8888/v1",
            api_key_encrypted="", api_key_env="", model="unsloth/NVIDIA-Nemotron-3.5-Bolt-E4B-GGUF",
            max_tokens=2048, context_tokens=context_tokens, timeout=60, is_default=True,
            web_search=web_search, created_at=T0, updated_at=T0,
        )
        s.add(p); s.flush()
        for task in ("extraccion_indicadores", "osint_campania", "analisis_profundo", "chat_campania"):
            s.add(LlmTaskConfig(task=task, chain_json=json.dumps([int(p.id)]), temperature=0.1,
                                think=False, updated_at=T0))
        s.commit()
    return eng


def _result(validated, tool=False):
    return {"provider": "unsloth-local", "model": "nemotron-e4b", "validated": validated, "tools_used": tool}


# --------------------------------------------------------------------------- chunker


def test_chunker_presupuesto_troceado_y_ventana_conservadora(monkeypatch):
    assert chunker.effective_window(0) == 8192
    monkeypatch.setenv("AI_DEFAULT_WINDOW", "2048")
    assert chunker.effective_window(0) == 2048
    assert chunker.input_budget(4096, "sys", 800) > 1000
    with pytest.raises(ValueError, match="demasiado pequeña"):
        chunker.input_budget(500, "x " * 2000, 800)
    items = [{"i": i, "ua": "Mozilla/5.0 " * 4} for i in range(40)]
    chunks = chunker.pack_items(items, 180)
    assert len(chunks) > 2 and sum(len(c) for c in chunks) == 40
    for c in chunks:
        if len(c) > 1:
            assert estimate_tokens(json.dumps(c, ensure_ascii=False)) <= 180
    huge = ("línea de log de prueba con texto suficiente para partir\n" * 80)
    parts = chunker.split_text(huge, 120)
    assert len(parts) > 2 and all(estimate_tokens(p) <= 160 for p in parts)
    blocks = chunker.pack_text_blocks(["bloque " * 40, "otro " * 40, "final " * 40], 100)
    assert len(blocks) >= 3


# --------------------------------------------------------------------------- evidencia


def test_build_campaign_evidence_agrega_logs_crudos_e_historial(tmp_path):
    eng = make_db(tmp_path)
    ch = EvidenceFakeCH(25)
    with Session(eng) as s:
        ev = agents._get_evidence("cmp-1", s, ch)
        assert ev["campaign_id"] == "cmp-1" and ev["zone"] == "alexmilla.net"
        assert ev["events_total"] == 25 and ev["events_sampled"] == 25
        assert ev["sample_strategy"] == "todos"
        assert len(ev["raw_events"]) == 25
        assert ev["raw_events"][0]["path"].startswith("/wp-config.php")
        assert ev["ips"][0]["ip"] == "1.2.3.4" and ev["ips"][0]["asn"] == "AS9009"
        assert ev["paths_detail"][0] == {"path": "/wp-config.php.bak", "count": 20}
        assert ev["user_agents_detail"][0]["count"] == 15
        assert ev["timeline"] and ev["timeline"][0]["count"] == 20
        assert ev["rules_detail"] and ev["rules_detail"][0]["rule_id"] == "sensitive-path-probe"
        assert ev["campaign_history"][0]["domain"] == "aiexplore.tech"
        assert ev["coverage"]["events_total"] == 25 and ev["coverage"]["unique_ips_exact"] == 2
        assert any("method" in x.lower() for x in ev["limitations"])
        assert ev["methods"] == [""] or isinstance(ev["methods"], list)
        # v0.0.0.18: bucket y modo de muestreo siempre presentes en coverage
        assert ev["coverage"]["timeline_bucket"] == "minute"
        assert ev["coverage"]["sample_mode"] == "all" and ev["coverage"]["sample_step"] == 0


def test_build_campaign_evidence_muestrea_equidistribuido_si_sobran_eventos(tmp_path):
    """Con más eventos que la muestra: 1 de cada N en vez de los primeros N (v0.0.0.18)."""
    eng = make_db(tmp_path)
    ch = StrideFakeCH(total=1500)
    with Session(eng) as s:
        ev = agents._get_evidence("cmp-1", s, ch)
        assert ch.saw_stride and not ch.saw_head
        assert ev["coverage"]["sample_mode"] == "stride"
        assert ev["coverage"]["sample_step"] == 3  # ceil(1500/600)
        assert ev["events_total"] == 1500 and len(ev["raw_events"]) == 500
        assert "1 de cada 3" in ev["sample_strategy"]
        assert any("equidistribuidos" in x for x in ev["limitations"])
        # la muestra cubre toda la ventana (stride 1 de cada 3 sobre 1500 eventos):
        # primer evento del intervalo, salto de 3s entre filas y último cerca del final
        assert ev["raw_events"][0]["datetime"] == "2026-12-27T10:00:00Z"
        assert ev["raw_events"][1]["datetime"] == "2026-12-27T10:00:03Z"
        assert ev["raw_events"][-1]["datetime"] == "2026-12-27T10:24:57Z"


def test_build_campaign_evidence_stride_no_soportado_cae_a_primeros(tmp_path):
    """Si ClickHouse no soporta window functions: respaldo a los primeros N con aviso."""
    eng = make_db(tmp_path)
    ch = StrideFakeCH(total=1500, fail_stride=True)
    with Session(eng) as s:
        ev = agents._get_evidence("cmp-1", s, ch)
        assert ch.saw_stride and ch.saw_head
        assert ev["coverage"]["sample_mode"] == "head"
        assert ev["sample_strategy"].startswith("primeros")
        assert any("eventos_crudos_muestreo" in w for w in ev["warnings"])


def test_build_campaign_evidence_timeline_adaptativo_por_ventana(tmp_path):
    """Ventanas largas usan bucket hora/día para cubrir la campaña completa."""
    from detection import correlation

    eng = make_db(tmp_path)
    ch = EvidenceFakeCH(25)
    with Session(eng) as s:
        camp = s.get(Campaign, "cmp-1")
        camp.ended_at = T0 + timedelta(days=3)
        s.add(camp)
        s.commit()
        ev = correlation.build_campaign_evidence("cmp-1", session=s, ch=ch)
        assert ev["coverage"]["timeline_bucket"] == "hour"
        assert any("toStartOfHour" in q for q in ch.queries)

    ch2 = EvidenceFakeCH(25)
    with Session(eng) as s:
        camp = s.get(Campaign, "cmp-1")
        camp.ended_at = T0 + timedelta(days=20)
        s.add(camp)
        s.commit()
        ev2 = correlation.build_campaign_evidence("cmp-1", session=s, ch=ch2)
        assert ev2["coverage"]["timeline_bucket"] == "day"
        assert any("toStartOfDay" in q for q in ch2.queries)


def test_build_campaign_evidence_reutiliza_baseline_sin_repetir_consultas(tmp_path):
    """`baseline` evita re-ejecutar el contexto (una sola consulta de conteo)."""
    from detection import correlation

    eng = make_db(tmp_path)
    ch = EvidenceFakeCH(25)
    with Session(eng) as s:
        ctx = correlation.build_campaign_context("cmp-1", session=s, ch=ch)
        count_queries = [q for q in ch.queries if q.startswith("SELECT count() FROM siem.events")]
        assert len(count_queries) == 1
        ev = correlation.build_campaign_evidence("cmp-1", session=s, ch=ch, baseline=ctx)
        count_queries = [q for q in ch.queries if q.startswith("SELECT count() FROM siem.events")]
        assert len(count_queries) == 1  # no se ha repetido el conteo del contexto
        assert ev["campaign_id"] == "cmp-1" and ev["zone"] == "alexmilla.net"
        assert ev["events_total"] == 25 and ev["raw_events"]


def test_merge_extractions_suma_conteos_y_deduplica():
    a = ChunkExtraction(indicators=[Indicator(type="ip", value="1.2.3.4", count=2, confidence=0.5,
                                              suggested_ioc=True, tags=["a"], role="scanner")],
                        behaviors=["b1"], evidence=[], limitations=["l1"])
    b = ChunkExtraction(indicators=[Indicator(type="ip", value="1.2.3.4", count=3, confidence=0.9,
                                              tags=["b"], suggested_ioc=False)],
                        behaviors=["b1", "b2"], evidence=[], limitations=["l1", "l2"])
    merged = agents.merge_extractions([a, b])
    assert len(merged["indicators"]) == 1
    ind = merged["indicators"][0]
    assert ind["count"] == 5 and ind["confidence"] == 0.9 and ind["suggested_ioc"] is True
    assert set(ind["tags"]) == {"a", "b"} and ind["role"] == "scanner"
    assert merged["behaviors"] == ["b1", "b2"] and merged["limitations"] == ["l1", "l2"]


# --------------------------------------------------------------------------- extractor troceado / pipeline


def test_extractor_trocea_por_ventana_fusiona_y_guarda_artefacto(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path, context_tokens=2200, web_search=False)
    ch = EvidenceFakeCH(70)
    calls: list[dict] = []
    progress: list[tuple] = []

    def fake_run_task(task, system, user, validators, config=None, **kwargs):
        payload = json.loads(user)
        calls.append({"task": task, "user": payload, "tokens": estimate_tokens(user), "kwargs": kwargs})
        assert task == "extraccion_indicadores"
        n = len(payload.get("events") or [])
        ind = Indicator(type="ip", value="1.2.3.4", role="scanner_ip", count=n,
                        confidence=0.8, suggested_ioc=True)
        return _result(ChunkExtraction(summary="trozo", indicators=[ind],
                                       behaviors=[f"eventos en trozo {payload.get('chunk_index')}"]))

    monkeypatch.setattr(ai_router, "run_task", fake_run_task)
    with Session(eng) as s:
        budget = agents._task_input_budget(s, "extraccion_indicadores", ai_router.EXTRACT_SYSTEM_PROMPT, 512)
        art = agents.run_extractor(
            "cmp-1", session=s, ch=ch,
            progress_cb=lambda **kw: progress.append((kw.get("phase"), kw.get("done"), kw.get("total"))),
        )
        payload = json.loads(art.payload)
        assert art.agent_id == "extractor_indicadores" and payload["status"] == "ok"
        assert payload["coverage"]["chunks_total"] >= 2
        assert payload["coverage"]["chunks_ok"] == payload["coverage"]["chunks_total"]
        assert len(calls) == payload["coverage"]["chunks_total"]
        assert all(c["tokens"] <= budget for c in calls)
        assert [c["user"].get("chunk_index") for c in calls] == list(range(1, len(calls) + 1))
        # El indicador se fusiona sumando los conteos de todos los trozos
        ind = next(i for i in payload["indicators"] if i["value"] == "1.2.3.4")
        assert ind["count"] == sum(len(c["user"].get("events") or []) for c in calls if c["user"].get("events"))
        assert any(p[0] == "extrayendo" for p in progress)
        assert payload["coverage"]["events_sampled"] == 70


def test_pipeline_completo_extrae_osint_y_analiza(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path, context_tokens=4096, web_search=True)
    ch = EvidenceFakeCH(25)
    calls: list[dict] = []

    def fake_run_task(task, system, user, validators, config=None, **kwargs):
        calls.append({"task": task, "kwargs": kwargs, "user": json.loads(user)})
        if task == "extraccion_indicadores":
            return _result(ChunkExtraction(
                summary="extracción",
                indicators=[Indicator(type="path", value="/wp-config.php.bak", role="target_path",
                                      count=20, confidence=0.9, suggested_ioc=True),
                            Indicator(type="user_agent", value="ARTEX/1.0", role="user_agent",
                                      count=10, confidence=0.7, suggested_ioc=True)],
                behaviors=["escaneo de backups wp-config"], evidence=[]))
        if task == "osint_campania":
            assert kwargs.get("server_tools") == ["web_search"] and kwargs.get("require_tools") is True
            return _result(OsintReport(
                status="ok", queries=["/wp-config.php.bak campaign"],
                findings=[OsintFinding(indicator="/wp-config.php.bak", summary="visto en escaneos",
                                       source_url="https://example.test/report", source_title="Reporte",
                                       known_campaign="scan-wp-config", confidence=0.8, verified=True)],
                known_campaigns=[{"name": "scan-wp-config", "confidence": 0.8, "evidence": "path",
                                  "source_url": "https://example.test/report"}],
                summary="hallazgo", limitations=[]), tool=True)
        assert task == "analisis_profundo"
        return _result(CampaignAnalysis.model_validate({
            "verdict": "recon", "confidence": 0.85, "campaign_type": "sensitive_path_probe",
            "framework_similarity": {"matches": ["escáneres clásicos"], "evidence": "paths"},
            "mitre_attack": ["T1083"], "severity": "media",
            "narrative": "## Resumen\nSondeo de backups.", "recommended_actions": ["Bloquear path"],
            "false_positive_risk": "bajo", "summary": "Sondeo de configuración",
            "ioc_candidates": [{"type": "path", "value": "/wp-config.php.bak", "confidence": 0.9,
                                "reason": "backup de configuración"}],
            "limitations": ["sin status"],
        }))

    monkeypatch.setattr(ai_router, "run_task", fake_run_task)
    with Session(eng) as s:
        analysis = agents.analyze_campaign("cmp-1", session=s, ch=ch)
        assert analysis.campaign_id == "cmp-1" and analysis.verdict == "recon"
        assert s.get(Campaign, "cmp-1").status == "analyzed"
        payload = json.loads(analysis.payload)
        assert payload["summary"] == "Sondeo de configuración"
        assert payload["osint_status"] == "ok" and payload["ioc_candidates"]
        # Si el analista no repite indicadores, se conservan los extraídos
        assert payload["indicators"] and {i["value"] for i in payload["indicators"]} == {
            "/wp-config.php.bak", "ARTEX/1.0"}
        tasks = [c["task"] for c in calls]
        assert tasks[0] == "extraccion_indicadores" and tasks[-1] == "analisis_profundo"
        assert tasks.count("osint_campania") == 1 and tasks.index("osint_campania") == len(tasks) - 2
        assert all(t == "extraccion_indicadores" for t in tasks[:-2])
        # El analista recibe la extracción y el OSINT
        analyst_ctx = calls[-1]["user"]
        assert analyst_ctx["extracted_indicators"]["indicators"][0]["value"] == "/wp-config.php.bak"
        assert analyst_ctx["osint"]["status"] == "ok" and analyst_ctx["osint"]["findings"][0]["verified"] is True
        assert analyst_ctx["coverage"]["events_total"] == 25
        assert s.exec(select(AgentArtifact).where(AgentArtifact.agent_id == "extractor_indicadores")).first() is not None
        assert s.exec(select(AgentArtifact).where(AgentArtifact.agent_id == "osint_web")).first() is not None


def test_osint_sin_perfil_web_search_queda_no_disponible(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path, context_tokens=4096, web_search=False)
    ch = EvidenceFakeCH(25)

    def fake_run_task(task, system, user, validators, config=None, **kwargs):
        assert task == "extraccion_indicadores"
        return _result(ChunkExtraction(indicators=[Indicator(type="ip", value="1.2.3.4")]))

    monkeypatch.setattr(ai_router, "run_task", fake_run_task)
    with Session(eng) as s:
        art = agents.run_osint("cmp-1", session=s, ch=ch, allow_unavailable=True)
        payload = json.loads(art.payload)
        assert payload["status"] == "unavailable"
        assert "Búsqueda web" in payload["reason"] and payload["findings"] == []
        with pytest.raises(AiError, match="Búsqueda web"):
            agents.run_osint("cmp-1", session=s, ch=ch, allow_unavailable=False)


def test_registry_require_tools_omite_perfiles_sin_web_search_y_exige_uno(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path, context_tokens=4096, web_search=False)
    with Session(eng) as s:
        # La cadena tiene un perfil local sin web_search: require_tools debe fallar con mensaje claro
        with pytest.raises(AiError, match="web_search"):
            registry._call_chain_once(
                registry.task_config(s, "osint_campania")["profiles"], "osint_campania", "sys", "{}",
                temperature=0.2, think=False, mode="json", validators={"osint_campania": OsintReport},
                session=s, server_tools=["web_search"], require_tools=True,
            )


def test_ai_provider_envia_herramientas_unsloth_solo_en_local_habilitado():
    captured: list[dict] = []

    def handler(request: httpx.Request):
        captured.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"choices": [{"message": {"content": "{\"ok\": true}"},
                                                     "finish_reason": "stop"}]})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    provider = AiProvider("unsloth", {
        "provider": "custom", "base_url": "http://10.0.0.198:8888/v1", "model": "unsloth/Nemotron",
        "api_key": "x", "server_tools": ["web_search"], "think": False, "max_tokens": 128, "retry_delay": 0,
    }, http_client=client)
    assert provider.chat("sys", "user", "unsloth/Nemotron", 0.2, json_mode=True) == "{\"ok\": true}"
    body = captured[-1]
    assert body["enable_tools"] is True and body["enabled_tools"] == ["web_search"]
    assert body["permission_mode"] == "off" and body["stream"] is False

    # En un proveedor cloud no se envían las herramientas de servidor aunque estén en cfg
    captured.clear()
    public = AiProvider("mistral", {
        "provider": "mistral", "base_url": "https://api.mistral.ai/v1", "model": "mistral-small-latest",
        "api_key": "x", "server_tools": ["web_search"], "think": False, "max_tokens": 128, "retry_delay": 0,
    }, http_client=client)
    public.chat("sys", "user", "mistral-small-latest", 0.2, json_mode=True)
    assert "enable_tools" not in captured[-1] and "enabled_tools" not in captured[-1]

    # Sin server_tools no se envía nada
    captured.clear()
    plain = AiProvider("llama", {
        "provider": "custom", "base_url": "http://10.0.0.9:8080/v1", "model": "m",
        "api_key": "", "think": False, "max_tokens": 128, "retry_delay": 0,
    }, http_client=client)
    plain.chat("sys", "user", "m", 0.2, json_mode=True)
    assert "enable_tools" not in captured[-1]


# --------------------------------------------------------------------------- chat


def test_chat_append_only_correccion_y_contexto(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path, context_tokens=4096, web_search=False)
    ch = EvidenceFakeCH(25)
    calls: list[dict] = []
    replies = [
        ChatReply(answer="La IP 1.2.3.4 usó ARTEX/1.0 y /wp-config.php.bak.",
                  sources=["logs ClickHouse", "informe"]),
        ChatReply(answer="Matiz: 5.6.7.8 usó Mozilla/5.0.", contradicts_previous=True,
                  correction_note="El mensaje anterior atribuyó el UA a 1.2.3.4; los logs muestran ambos.",
                  sources=["logs ClickHouse"]),
    ]

    def fake_run_task(task, system, user, validators, config=None, **kwargs):
        calls.append({"task": task, "user": json.loads(user), "tokens": estimate_tokens(user), "kwargs": kwargs})
        assert task == "chat_campania"
        return _result(replies.pop(0))

    monkeypatch.setattr(ai_router, "run_task", fake_run_task)
    with Session(eng) as s:
        # Análisis previo que no debe modificarse
        original = json.dumps({"verdict": "recon", "narrative": "informe original", "indicators": []})
        analysis = AiAnalysis(campaign_id="cmp-1", provider="p", model="m", verdict="recon",
                              confidence=0.8, payload=original, created_at=T0)
        s.add(analysis); s.commit(); s.refresh(analysis)
        u1 = CampaignChatMessage(campaign_id="cmp-1", role="user", author_username="ana",
                                 content="¿Qué UA usó 1.2.3.4?", created_at=T0)
        s.add(u1); s.commit(); s.refresh(u1)
        budget = agents._task_input_budget(s, "chat_campania", ai_router.CHAT_SYSTEM_PROMPT, 1500)
        a1 = agents.run_campaign_chat_reply("cmp-1", u1.id, session=s, ch=ch)
        assert a1.role == "assistant" and "1.2.3.4" in a1.content and a1.correction_of_id is None
        meta1 = json.loads(a1.sources_json)
        assert meta1["contradicts_previous"] is False and "logs ClickHouse" in meta1["sources"]
        first = calls[0]
        assert first["tokens"] <= budget
        assert first["user"]["pregunta"] == "¿Qué UA usó 1.2.3.4?"
        assert first["user"]["informe_actual"]["narrative"] == "informe original"
        assert first["user"]["logs_relevantes"]  # recuperados de ClickHouse
        assert first["kwargs"].get("server_tools") is None

        u2 = CampaignChatMessage(campaign_id="cmp-1", role="user", author_username="ana",
                                 content="¿Y 1.2.3.4 tiene algo que ver con campañas conocidas?", created_at=T0)
        s.add(u2); s.commit(); s.refresh(u2)
        a2 = agents.run_campaign_chat_reply("cmp-1", u2.id, session=s, ch=ch)
        assert a2.correction_of_id == a1.id and a2.role == "assistant"
        meta2 = json.loads(a2.sources_json)
        assert meta2["contradicts_previous"] is True and "mensaje anterior" in meta2["correction_note"].lower()
        history = calls[1]["user"]["historial"]
        assert [h["role"] for h in history] == ["user", "assistant", "user"]
        assert history[1]["content"] == a1.content
        # Nada anterior se modifica: análisis, mensajes y orden append-only
        s.refresh(analysis); s.refresh(u1); s.refresh(a1)
        assert analysis.payload == original
        assert u1.content == "¿Qué UA usó 1.2.3.4?" and a1.content.startswith("La IP")
        msgs = list(s.exec(select(CampaignChatMessage).order_by(CampaignChatMessage.id)).all())
        assert [m.role for m in msgs] == ["user", "assistant", "user", "assistant"]
        assert len(msgs) == 4


def test_chat_valida_pregunta_y_mensaje(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path)
    with Session(eng) as s:
        for bad in ("", "   ", "x" * (agents.MAX_CHAT_QUESTION_LENGTH + 1)):
            with pytest.raises(agents.AgentError):
                agents.clean_chat_question(bad)
        with pytest.raises(AiError, match="no encontrado"):
            agents.run_campaign_chat_reply("cmp-1", 999, session=s, ch=None)


# --------------------------------------------------------------------------- informe a medida y tablas del chat (v0.0.0.21)


def test_chatreply_data_table_normaliza_y_se_guarda_en_meta(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path)
    ch = EvidenceFakeCH(10)

    # Normalización del esquema: números a texto, dict-fila a lista, tabla vacía -> None
    t = ChatReply.model_validate({
        "answer": "Tabla con las IPs",
        "data_table": {"title": "Top IPs", "columns": ["IP", "Eventos"],
                       "rows": [["1.2.3.4", 15], {"IP": "5.6.7.8", "Eventos": 10}]},
    })
    assert t.data_table is not None and t.data_table.columns == ["IP", "Eventos"]
    assert t.data_table.rows == [["1.2.3.4", "15"], ["5.6.7.8", "10"]]
    assert ChatReply.model_validate({"answer": "x", "data_table": {}}).data_table is None
    assert ChatReply.model_validate({"answer": "x", "data_table": None}).data_table is None

    def fake_run_task(task, system, user, validators, config=None, **kwargs):
        assert task == "chat_campania"
        return _result(ChatReply(
            answer="Aquí tienes la tabla de IPs con sus eventos.",
            sources=["logs ClickHouse"],
            data_table={"title": "IPs por eventos", "columns": ["ip", "eventos"],
                        "rows": [["1.2.3.4", 15], ["5.6.7.8", 10]]},
        ))

    monkeypatch.setattr(ai_router, "run_task", fake_run_task)
    with Session(eng) as s:
        u = CampaignChatMessage(campaign_id="cmp-1", role="user", author_username="ana",
                                 content="Dame las IPs con sus eventos en una tabla", created_at=T0)
        s.add(u)
        s.commit()
        s.refresh(u)
        a = agents.run_campaign_chat_reply("cmp-1", u.id, session=s, ch=ch)
        meta = json.loads(a.sources_json)
        assert meta["data_table"]["title"] == "IPs por eventos"
        assert meta["data_table"]["columns"] == ["ip", "eventos"]
        assert meta["data_table"]["rows"] == [["1.2.3.4", "15"], ["5.6.7.8", "10"]]


def test_run_custom_report_genera_markdown_y_valida_instrucciones(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path)
    ch = EvidenceFakeCH(25)

    with pytest.raises(agents.AgentError):
        agents.clean_custom_instructions("")
    with pytest.raises(agents.AgentError):
        agents.clean_custom_instructions("x" * (agents.MAX_CUSTOM_INSTRUCTIONS + 1))
    assert agents.clean_custom_instructions("  informe ejecutivo  ") == "informe ejecutivo"

    seen: dict = {}

    def fake_text_task(task, system, user, **kwargs):
        seen["task"] = task
        seen["system"] = system
        seen["user"] = json.loads(user)
        return {"provider": "unsloth-local", "model": "nemotron-e4b",
                "text": "## Informe ejecutivo\n\nResumen para dirección, sin IPs internas."}

    monkeypatch.setattr(ai_router, "run_text_task", fake_text_task)
    with Session(eng) as s:
        art = agents.run_custom_report("cmp-1", "Informe ejecutivo sin IPs internas", session=s, ch=ch)
        assert seen["task"] == "informe_a_medida"
        assert "instrucciones" in seen["system"].lower() or "instrucciones" in seen["user"]
        assert seen["user"]["instrucciones"] == "Informe ejecutivo sin IPs internas"
        assert seen["user"]["campaign_id"] == "cmp-1"
        payload = json.loads(art.payload)
        assert art.agent_id == "informe_personalizado"
        assert payload["status"] == "ok"
        assert payload["report_md"].startswith("## Informe ejecutivo")
        assert payload["instructions"] == "Informe ejecutivo sin IPs internas"
        assert payload["provider"] == "unsloth-local" and payload["model"] == "nemotron-e4b"

        result = agents.run_single_agent("informe_personalizado", "cmp-1", session=s, ch=ch,
                                         instructions="otro informe más breve")
        assert result["agent_id"] == "informe_personalizado" and result["status"] == "ok"
        assert result["chars"] == len(payload["report_md"])

        # Sin instrucciones el agente no arranca
        with pytest.raises(agents.AgentError):
            agents.run_single_agent("informe_personalizado", "cmp-1", session=s, ch=ch)

        # Si el modelo no devuelve texto, error accionable
        monkeypatch.setattr(ai_router, "run_text_task",
                            lambda *a, **k: {"provider": "p", "model": "m", "text": "   "})
        with pytest.raises(AiError, match="vacío"):
            agents.run_custom_report("cmp-1", "informe imposible", session=s, ch=ch)


# --------------------------------------------------------------------------- robustez v0.0.0.10


def test_esquemas_tolerantes_framework_similarity_y_campos_de_texto():
    base = {
        "verdict": "recon", "confidence": 0.8, "campaign_type": "scan",
        "framework_similarity": "escáneres clásicos",
        "severity": "media", "narrative": "n", "false_positive_risk": "bajo",
    }
    m = CampaignAnalysis.model_validate(base)
    assert m.framework_similarity.matches == ["escáneres clásicos"] and m.framework_similarity.evidence == ""
    m2 = CampaignAnalysis.model_validate({**base, "framework_similarity": ["ARTEX", "Nuclei"]})
    assert m2.framework_similarity.matches == ["ARTEX", "Nuclei"]
    m3 = CampaignAnalysis.model_validate({**base, "framework_similarity": {"ARTEX": "UA observado"}})
    assert m3.framework_similarity.matches == ["ARTEX"]
    # Texto devuelto como lista/dict no tumba el esquema
    ce = ChunkExtraction.model_validate({
        "summary": ["resumen 1", "resumen 2"],
        "indicators": [{"type": "ip", "value": ["1.2.3.4"], "role": {"text": "scanner"}}],
    })
    assert ce.summary == "resumen 1; resumen 2"
    assert ce.indicators[0].value == "1.2.3.4" and ce.indicators[0].role == "scanner"
    osint = OsintReport.model_validate({"status": {"text": "ok"}, "summary": ["a", "b"]})
    assert osint.status == "ok" and osint.summary == "a; b"
    chat = ChatReply.model_validate({"answer": ["línea 1", "línea 2"], "sources": "logs"})
    assert "línea 1" in chat.answer and chat.sources == ["logs"]
    # La validación estricta de los campos de clasificación se mantiene
    with pytest.raises(Exception):
        CampaignAnalysis.model_validate({**base, "verdict": "hackeado"})
    with pytest.raises(Exception):
        CampaignAnalysis.model_validate({**base, "severity": "extrema"})


def test_extract_json_block_candidatos_comas_y_vallas():
    from ai.transport import extract_json_block

    assert extract_json_block('Aquí tienes: ```json\n{"a": 1}\n``` y más') == {"a": 1}
    assert extract_json_block('{"a": [1, 2,], }') == {"a": [1, 2]}
    assert extract_json_block('texto {roto} luego {"ok": true} fin') == {"ok": True}
    assert extract_json_block('[{"type": "ip", "value": "1.2.3.4"}]') == [{"type": "ip", "value": "1.2.3.4"}]
    with pytest.raises(ValueError, match="JSON"):
        extract_json_block("no hay ningún objeto aquí")


def test_registry_reintento_reparacion_json_y_validacion(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path, context_tokens=4096, web_search=False)
    valid = CampaignAnalysis.model_validate({
        "verdict": "recon", "confidence": 0.8, "campaign_type": "scan",
        "framework_similarity": "escáneres clásicos", "severity": "media",
        "narrative": "n", "false_positive_risk": "bajo",
    }).model_dump_json()

    class FakeProvider:
        responses: list[str] = []
        calls: list[dict] = []

        def __init__(self, name, cfg):
            self.cfg = cfg

        def chat(self, system, user, model, temperature, json_mode=True):
            FakeProvider.calls.append({"system": system, "user": user, "json_mode": json_mode,
                                       "max_tokens": self.cfg.get("max_tokens")})
            return FakeProvider.responses.pop(0)

    monkeypatch.setattr(registry, "AiProvider", FakeProvider)
    with Session(eng) as s:
        # 1) Prosa sin JSON -> reintento correctivo -> JSON válido (con framework_similarity string)
        FakeProvider.calls = []
        FakeProvider.responses = ["No puedo devolver JSON ahora mismo, lo siento.", valid]
        res = registry.execute_task(
            "analisis_profundo", "sys", "contexto", validators={"analisis_profundo": CampaignAnalysis}, session=s,
        )
        assert res["validated"].framework_similarity.matches == ["escáneres clásicos"]
        assert res["repair_attempts"] == 1 and len(FakeProvider.calls) == 2
        assert "CORRECCIÓN OBLIGATORIA" in FakeProvider.calls[1]["system"]
        assert FakeProvider.calls[0]["json_mode"] is True and FakeProvider.calls[1]["json_mode"] is True

        # 2) JSON válido pero esquema inválido (verdict) -> reintento
        FakeProvider.calls = []
        bad = json.loads(valid); bad["verdict"] = "hackeado"
        FakeProvider.responses = [json.dumps(bad), valid]
        res2 = registry.execute_task(
            "analisis_profundo", "sys", "contexto", validators={"analisis_profundo": CampaignAnalysis}, session=s,
        )
        assert res2["repair_attempts"] == 1 and res2["validated"].verdict == "recon"
        assert len(FakeProvider.calls) == 2

        # 3) Lista directa de indicadores -> se envuelve en {"indicators": [...]}
        FakeProvider.calls = []
        FakeProvider.responses = ['[{"type": "ip", "value": "1.2.3.4", "count": 2}]']
        res3 = registry.execute_task(
            "extraccion_indicadores", "sys", "trozo", validators={"extraccion_indicadores": ChunkExtraction}, session=s,
        )
        assert res3["repair_attempts"] == 0 and res3["validated"].indicators[0].value == "1.2.3.4"
        assert len(FakeProvider.calls) == 1

        # 4) Si el reintento también falla, el error es claro y no hay tercer intento
        FakeProvider.calls = []
        FakeProvider.responses = ["texto sin json", "otra vez texto"]
        with pytest.raises(AiError, match="reintento de reparación"):
            registry.execute_task(
                "analisis_profundo", "sys", "contexto", validators={"analisis_profundo": CampaignAnalysis}, session=s,
            )
        assert len(FakeProvider.calls) == 2


def test_pipeline_extractor_falla_guarda_error_y_osint_skipped_con_motivo(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path, context_tokens=4096, web_search=True)
    ch = EvidenceFakeCH(25)
    calls: list[str] = []

    def fake_run_task(task, system, user, validators, config=None, **kwargs):
        calls.append(task)
        if task == "extraccion_indicadores":
            raise AiError("Toda la cadena 'extraccion_indicadores' falló. Último error: sin JSON")
        if task == "osint_campania":
            raise AssertionError("OSINT no debería llamarse si la extracción falló")
        assert task == "analisis_profundo"
        return _result(CampaignAnalysis.model_validate({
            "verdict": "recon", "confidence": 0.6, "campaign_type": "scan",
            "framework_similarity": {}, "severity": "media", "narrative": "informe base",
            "recommended_actions": [], "false_positive_risk": "medio",
        }))

    monkeypatch.setattr(ai_router, "run_task", fake_run_task)
    with Session(eng) as s:
        analysis = agents.analyze_campaign("cmp-1", session=s, ch=ch)
        assert analysis.verdict == "recon" and analysis.campaign_id == "cmp-1"
        assert calls.count("extraccion_indicadores") == 2  # 2 trozos fallidos
        assert calls[-1] == "analisis_profundo" and "osint_campania" not in calls
        ext = agents.latest_artifact(s, "cmp-1", "extractor_indicadores")
        ep = json.loads(ext.payload)
        assert ep["status"] == "error" and "no pudo analizar ningún trozo" in ep["reason"]
        assert ep["coverage"]["chunks_total"] >= 1 and ep["coverage"]["chunks_ok"] == 0
        osint = agents.latest_artifact(s, "cmp-1", "osint_web")
        op = json.loads(osint.payload)
        assert op["status"] == "skipped" and op["reason"].startswith("Extracción falló:")
        from ai import jobs as ai_jobs

        warn = ai_jobs._pipeline_warnings(s, "cmp-1")
        assert warn["extractor_status"] == "error" and warn["osint_status"] == "skipped"
        assert any(w.startswith("Extractor:") for w in warn["warnings"])
        assert any(w.startswith("OSINT (skipped): Extracción falló:") for w in warn["warnings"])

        # Botón individual del extractor: guarda artefacto error y falla el job con el motivo
        with pytest.raises(AiError, match="no pudo analizar ningún trozo"):
            agents.run_extractor("cmp-1", session=s, ch=ch)
        assert json.loads(agents.latest_artifact(s, "cmp-1", "extractor_indicadores").payload)["status"] == "error"


def test_timeout_da_mensaje_accionable_sin_reintento():
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        raise httpx.ReadTimeout("timed out", request=request)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    provider = AiProvider("RX580", {
        "provider": "custom", "base_url": "http://10.0.0.198:8888/v1",
        "model": "unsloth/Qwen3.5-9B-GGUF", "api_key": "", "think": False,
        "max_tokens": 512, "timeout": 120, "retry_delay": 0,
    }, http_client=client)
    with pytest.raises(ProviderError) as exc:
        provider.chat("sys", "user", "unsloth/Qwen3.5-9B-GGUF", 0.1, json_mode=True)
    msg = str(exc.value)
    assert "superó el timeout de 120 s" in msg and "ReadTimeout" in msg
    assert "Reduce max_tokens" in msg and "max_input_tokens" in msg and "think" in msg
    assert calls["n"] == 1  # un timeout no reintenta


def test_max_input_tokens_limita_el_presupuesto_de_entrada(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path, context_tokens=16384, web_search=True)
    with Session(eng) as s:
        profile = s.exec(select(LlmProfile)).first()
        profile.max_input_tokens = 2500
        s.add(profile); s.commit()
        capped = agents._task_input_budget(s, "extraccion_indicadores", ai_router.EXTRACT_SYSTEM_PROMPT, 512)
        expected = chunker.input_budget(2500, ai_router.EXTRACT_SYSTEM_PROMPT, 512)
        assert capped == expected and capped < chunker.input_budget(16384, ai_router.EXTRACT_SYSTEM_PROMPT, 512)
        profile.max_input_tokens = 0
        s.add(profile); s.commit()
        uncapped = agents._task_input_budget(s, "extraccion_indicadores", ai_router.EXTRACT_SYSTEM_PROMPT, 512)
        assert uncapped == chunker.input_budget(16384, ai_router.EXTRACT_SYSTEM_PROMPT, 512)
        # save_profile valida el nuevo campo
        p2 = registry.save_profile(
            s, name="con-tope", provider="custom", api_url="http://10.0.0.9:8080/v1",
            model="m", max_input_tokens=4096,
        )
        assert p2.max_input_tokens == 4096
        with pytest.raises(registry.ConfigError, match="max_input_tokens"):
            registry.save_profile(s, name="malo", provider="custom", api_url="http://h", model="m", max_input_tokens=-1)


def test_test_profile_extraction_ok_y_error(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path)
    with Session(eng) as s:
        profile = s.exec(select(LlmProfile)).first()

        class FakeOk:
            def __init__(self, name, cfg): pass
            def chat(self, system, user, model, temperature, json_mode=True):
                return '{"summary": "ok", "indicators": [{"type": "path", "value": "/wp-config.php.bak"}]}'

        monkeypatch.setattr(registry, "AiProvider", FakeOk)
        res = registry.test_profile_extraction(profile)
        assert res["ok"] is True and res["indicators"] == 1 and "JSON válido" in res["detail"]
        assert res["max_tokens"] <= 512 and res["ms"] >= 0

        class FakeTimeout:
            def __init__(self, name, cfg): pass
            def chat(self, *a, **k):
                raise ProviderError("El modelo en unsloth superó el timeout de 120 s (ReadTimeout)")

        monkeypatch.setattr(registry, "AiProvider", FakeTimeout)
        bad = registry.test_profile_extraction(profile)
        assert bad["ok"] is False and "timeout" in bad["detail"].lower() and bad["indicators"] == 0


def test_telemetria_registra_repair_attempts(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path, context_tokens=4096, web_search=False)
    valid = CampaignAnalysis.model_validate({
        "verdict": "recon", "confidence": 0.8, "campaign_type": "scan", "framework_similarity": "x",
        "severity": "media", "narrative": "n", "false_positive_risk": "bajo",
    }).model_dump_json()

    class FakeProvider:
        responses = ["texto sin json", valid]
        def __init__(self, name, cfg): pass
        def chat(self, *a, **k): return FakeProvider.responses.pop(0)

    monkeypatch.setattr(registry, "AiProvider", FakeProvider)
    from app.models import LlmCallLog
    with Session(eng) as s:
        registry.execute_task("analisis_profundo", "sys", "ctx",
                              validators={"analisis_profundo": CampaignAnalysis}, session=s)
        logs = list(s.exec(select(LlmCallLog).where(LlmCallLog.task == "analisis_profundo").order_by(LlmCallLog.id)).all())
        assert len(logs) == 2
        assert logs[0].ok is False and logs[0].repair_attempts == 0
        assert logs[1].ok is True and logs[1].repair_attempts == 1


def test_transform_desenvuelve_array_y_doble_codificado_para_analisis():
    valid = {
        "verdict": "recon", "confidence": 0.8, "campaign_type": "scan", "framework_similarity": {},
        "severity": "media", "narrative": "n", "false_positive_risk": "bajo",
    }
    # Array con un objeto (Qwen a veces devuelve [{...}])
    res = registry._transform("json", {"analisis_profundo": CampaignAnalysis}, "analisis_profundo",
                              json.dumps([valid]))
    assert res["validated"].verdict == "recon"
    # Array con varios objetos: elige el que tiene claves del informe
    res2 = registry._transform("json", {"analisis_profundo": CampaignAnalysis}, "analisis_profundo",
                               json.dumps([{"nota": "x"}, valid]))
    assert res2["validated"].campaign_type == "scan"
    # JSON doblemente codificado (string que contiene JSON)
    res3 = registry._transform("json", {"analisis_profundo": CampaignAnalysis}, "analisis_profundo",
                               json.dumps(json.dumps(valid)))
    assert res3["validated"].verdict == "recon"
    # Escalar / texto sin forma de objeto: error con tipo y preview
    with pytest.raises(ValueError) as exc:
        registry._transform("json", {"analisis_profundo": CampaignAnalysis}, "analisis_profundo", '"solo texto"')
    msg = str(exc.value)
    assert "no es un objeto" in msg and "tipo str" in msg and "solo texto" in msg
    # Lista de indicadores directa sigue envolviéndose para extracción
    with pytest.raises(ValueError):
        registry._transform("json", {"analisis_profundo": CampaignAnalysis}, "analisis_profundo", "[]")


def test_unwrap_json_rechaza_indicador_para_analisis_y_elige_valido():
    valid = {
        "verdict": "recon", "confidence": 0.7, "campaign_type": "scan", "framework_similarity": {},
        "severity": "media", "narrative": "n", "false_positive_risk": "bajo",
    }
    indicator = {"type": "ip", "value": "1.2.3.4", "suggested_ioc": True}
    # Un indicador suelto o una lista de indicadores NO es un CampaignAnalysis
    for raw in (json.dumps(indicator), json.dumps([indicator]), json.dumps([indicator, {"type": "path", "value": "/x"}])):
        with pytest.raises(ValueError) as exc:
            registry._transform("json", {"analisis_profundo": CampaignAnalysis}, "analisis_profundo", raw)
        msg = str(exc.value)
        assert "no tiene forma de CampaignAnalysis" in msg and "faltan claves" in msg
        assert "verdict" in msg and "type" in msg  # se ve el preview del indicador
    # Lista con un objeto válido entre indicadores: elige el válido
    res = registry._transform("json", {"analisis_profundo": CampaignAnalysis}, "analisis_profundo",
                              json.dumps([indicator, valid]))
    assert res["validated"].verdict == "recon"
    # Chat: lista con un objeto con answer (ignora ruido sin answer)
    res_chat = registry._transform("json", {"chat_campania": ChatReply}, "chat_campania",
                                   json.dumps([{"foo": 1}, {"answer": "hola", "sources": []}]))
    assert res_chat["validated"].answer == "hola"
    with pytest.raises(ValueError, match="no tiene forma de ChatReply"):
        registry._transform("json", {"chat_campania": ChatReply}, "chat_campania",
                            json.dumps([{"foo": 1}]))


def test_run_analyst_reintento_compacto_y_fallback(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path, context_tokens=4096, web_search=False)
    ch = EvidenceFakeCH(25)
    valid = {
        "verdict": "recon", "confidence": 0.8, "campaign_type": "scan", "framework_similarity": {},
        "severity": "media", "narrative": "informe del modelo", "false_positive_risk": "bajo",
    }
    calls: list[dict] = []

    def make_fake(mode: str):
        def fake_run_task(task, system, user, validators, config=None, **kwargs):
            assert task == "analisis_profundo"
            calls.append({"tokens": estimate_tokens(user), "payload": json.loads(user)})
            if mode == "always_fail" or len(calls) == 1:
                raise AiError("Toda la cadena 'analisis_profundo' falló. Último error: ValidationError: "
                              "el JSON no tiene forma de CampaignAnalysis")
            return _result(CampaignAnalysis.model_validate(valid))
        return fake_run_task

    with Session(eng) as s:
        art = agents.save_artifact(s, "cmp-1", "extractor_indicadores", {
            "status": "ok",
            "indicators": [
                {"type": "ip", "value": "1.2.3.4", "role": "scanner_ip", "count": 15,
                 "confidence": 0.9, "suggested_ioc": True, "source": "logs", "tags": [], "notes": ""},
                {"type": "path", "value": "/wp-config.php.bak", "role": "target_path", "count": 20,
                 "confidence": 0.8, "suggested_ioc": True, "source": "logs", "tags": [], "notes": ""},
            ],
            "behaviors": ["Sondeo de backups de wp-config"],
            "evidence": [{"claim": "Sondeo", "evidence": "20 eventos a /wp-config.php.bak", "confidence": 0.9, "source": "logs"}],
            "limitations": ["Sin method/status"],
        }, provider="unsloth-local", model="qwen")
        # 1) Primer intento falla; el reintento compacto devuelve análisis válido
        monkeypatch.setattr(ai_router, "run_task", make_fake("retry_ok"))
        a1 = agents.run_analyst("cmp-1", session=s, ch=ch, extraction_artifact=art)
        p1 = json.loads(a1.payload)
        assert p1["verdict"] == "recon" and p1["analysis_fallback"] is False
        assert len(calls) == 2 and calls[1]["tokens"] <= calls[0]["tokens"]
        assert "analista final" in calls[0]["payload"]["task"]
        assert a1.provider == "unsloth-local"

        # 2) Ambos intentos fallan -> informe de respaldo determinista con la extracción
        calls.clear()
        monkeypatch.setattr(ai_router, "run_task", make_fake("always_fail"))
        s.get(Campaign, "cmp-1").status = "new"; s.add(s.get(Campaign, "cmp-1")); s.commit()
        a2 = agents.run_analyst("cmp-1", session=s, ch=ch, extraction_artifact=art)
        p2 = json.loads(a2.payload)
        assert a2.provider == "fallback" and a2.model == "evidencia+agentes"
        assert p2["analysis_fallback"] is True and a2.verdict == "unknown" and a2.confidence == 0.0
        assert "informe de respaldo" in p2["fallback_reason"].lower() or "no tiene forma" in p2["fallback_reason"]
        assert {i["value"] for i in p2["indicators"]} == {"1.2.3.4", "/wp-config.php.bak"}
        assert p2["ioc_candidates"] and "Informe automático de respaldo" in p2["summary"]
        assert "Aviso" in p2["narrative"] and "Sondeo de backups" in p2["narrative"]
        assert p2["limitations"] and any("Sin method/status" in x for x in p2["limitations"])
        assert p2["analysis_fallback"] is True and p2["coverage"].get("fallback") is True
        # v0.0.0.22: tras el compacto hay un tercer intento estricto con plantilla
        assert len(calls) == 3 and "plantilla_respuesta" in calls[2]["payload"]
        assert len(calls) == 3 and s.get(Campaign, "cmp-1").status == "analyzed"

        # 3) Sin material previo (extractor error) el respaldo se construye solo con la evidencia:
        #    el job de análisis nunca se queda sin informe.
        calls.clear()
        err_art = agents.save_error_artifact(s, "cmp-1", "extractor_indicadores", "falló")
        a3 = agents.run_analyst("cmp-1", session=s, ch=ch, extraction_artifact=err_art)
        p3 = json.loads(a3.payload)
        assert a3.provider == "fallback" and p3["analysis_fallback"] is True
        assert p3["verdict"] == "unknown" and p3["confidence"] == 0.0
        assert p3["indicators"] == [] and p3["ioc_candidates"] == []
        assert "Informe automático de respaldo" in p3["summary"]
        assert "Paths más solicitados" in p3["narrative"] and "/wp-config.php.bak" in p3["narrative"]
        assert p3["limitations"] and p3["coverage"].get("fallback") is True
        assert s.get(Campaign, "cmp-1").status == "analyzed"


def test_run_analyst_intento_estricto_con_plantilla_y_sin_listas(tmp_path, monkeypatch):
    """v0.0.0.22: si compacto falla, tercer intento con plantilla literal y sin listas largas."""
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path, context_tokens=4096, web_search=False)
    ch = EvidenceFakeCH(25)
    valid = {
        "verdict": "recon", "confidence": 0.8, "campaign_type": "scan", "framework_similarity": {},
        "severity": "media", "narrative": "informe estricto del modelo", "false_positive_risk": "bajo",
    }
    calls: list[dict] = []

    def fake_run_task(task, system, user, validators, config=None, **kwargs):
        assert task == "analisis_profundo"
        calls.append({"system": system, "user": json.loads(user)})
        if len(calls) <= 2:
            raise AiError("Toda la cadena 'analisis_profundo' falló. Último error: el JSON no tiene "
                          "forma de CampaignAnalysis (recibido tipo list)")
        return _result(CampaignAnalysis.model_validate(valid))

    monkeypatch.setattr(ai_router, "run_task", fake_run_task)
    with Session(eng) as s:
        a = agents.run_analyst("cmp-1", session=s, ch=ch)
        assert len(calls) == 3  # normal -> compacto -> estricto con plantilla
        strict = calls[2]
        assert "MODO ESTRICTO" in strict["system"]
        assert strict["user"]["plantilla_respuesta"]["verdict"] == "unknown"
        assert strict["user"]["plantilla_respuesta"]["narrative"]
        # El payload estricto no lleva las listas largas que el modelo copiaba
        for lista in ("ips", "paths", "user_agents", "timeline", "campaign_history", "extracted_indicators"):
            assert lista not in strict["user"]
        assert "instrucciones" in strict["user"]
        p = json.loads(a.payload)
        assert a.provider == "unsloth-local" and p["analysis_fallback"] is False
        assert p["narrative"] == "informe estricto del modelo"


def test_run_single_agent_analista_incluye_artefactos_existentes(tmp_path, monkeypatch):
    """v0.0.0.22: «Generar informe» sintetiza la extracción y el OSINT ya guardados."""
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path, context_tokens=4096, web_search=False)
    ch = EvidenceFakeCH(25)
    valid = {
        "verdict": "recon", "confidence": 0.8, "campaign_type": "scan", "framework_similarity": {},
        "severity": "media", "narrative": "informe", "false_positive_risk": "bajo",
    }
    calls: list[dict] = []

    def fake_run_task(task, system, user, validators, config=None, **kwargs):
        calls.append(json.loads(user))
        return _result(CampaignAnalysis.model_validate(valid))

    monkeypatch.setattr(ai_router, "run_task", fake_run_task)
    with Session(eng) as s:
        agents.save_artifact(s, "cmp-1", "extractor_indicadores", {
            "status": "ok",
            "indicators": [{"type": "ip", "value": "1.2.3.4", "role": "scanner_ip", "count": 5,
                            "confidence": 0.9, "suggested_ioc": True, "source": "logs",
                            "tags": [], "notes": ""}],
            "behaviors": ["Sondeo"], "evidence": [], "limitations": [], "coverage": {},
        }, provider="unsloth-local", model="qwen")
        agents.save_artifact(s, "cmp-1", "osint_web", {
            "status": "ok",
            "findings": [{"indicator": "1.2.3.4", "summary": "escáner conocido",
                          "source_url": "https://example.com/scan"}],
            "known_campaigns": [], "summary": "", "limitations": [], "queries": [],
            "provider": "unsloth-local", "model": "qwen",
        }, provider="unsloth-local", model="qwen")
        res = agents.run_single_agent("analista_campana", "cmp-1", session=s, ch=ch)
        assert res["agent_id"] == "analista_campana"
        payload = calls[0]
        assert payload["extracted_indicators"]["indicators"][0]["value"] == "1.2.3.4"
        assert payload["osint"]["status"] == "ok"
        assert payload["osint"]["findings"][0]["source_url"] == "https://example.com/scan"


def test_fallback_distingue_extraccion_no_ejecutada_fallida_o_vacia(tmp_path, monkeypatch):
    """v0.0.0.22: el respaldo explica por qué no hay indicadores (no ejecutada/falló/vacía)."""
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path, context_tokens=4096, web_search=False)
    ch = EvidenceFakeCH(25)

    def failing(task, system, user, validators, config=None, **kwargs):
        raise AiError("Toda la cadena 'analisis_profundo' falló. Último error: el JSON no tiene "
                      "forma de CampaignAnalysis")

    monkeypatch.setattr(ai_router, "run_task", failing)
    with Session(eng) as s:
        # Sin artefacto del extractor: «no se ha ejecutado»
        a = agents.run_analyst("cmp-1", session=s, ch=ch)
        p = json.loads(a.payload)
        assert "no se ha ejecutado" in p["summary"]
        assert any("No se ha ejecutado la extracción de indicadores" in x for x in p["limitations"])
        # Extractor OK pero vacío: «sin indicadores estructurados»
        ok_art = agents.save_artifact(s, "cmp-1", "extractor_indicadores", {
            "status": "ok", "indicators": [], "behaviors": [], "evidence": [], "limitations": [],
        }, provider="p", model="m")
        a2 = agents.run_analyst("cmp-1", session=s, ch=ch, extraction_artifact=ok_art)
        p2 = json.loads(a2.payload)
        assert "sin indicadores estructurados" in p2["summary"]
        assert any("no devolvió indicadores estructurados" in x for x in p2["limitations"])
        # Extractor en error: se explica el fallo real
        err_art = agents.save_error_artifact(s, "cmp-1", "extractor_indicadores", "timeout del proveedor")
        a3 = agents.run_analyst("cmp-1", session=s, ch=ch, extraction_artifact=err_art)
        p3 = json.loads(a3.payload)
        assert "el extractor falló" in p3["summary"]
        assert any("timeout del proveedor" in x for x in p3["limitations"])


def test_system_prompt_analista_incluye_esqueleto_del_contrato():
    """El prompt debe mostrar el objeto CampaignAnalysis literal, no solo prosa."""
    prompt = ai_router.SYSTEM_PROMPT
    assert "EJEMPLO DE FORMA" in prompt
    assert "EJEMPLO DE SALIDA" not in prompt  # v0.0.0.22: sin ejemplo anidado copiable
    assert '{"verdict":' in prompt
    for key in ('"verdict"', '"confidence"', '"campaign_type"', '"severity"', '"narrative"',
                '"false_positive_risk"', '"indicators"', '"recommended_actions"', '"ioc_candidates"'):
        assert key in prompt
    assert "nunca un array" in prompt.lower()
    # Regresión (v0.0.0.22): el ejemplo NO debe contener un indicador anidado completo,
    # porque los modelos pequeños copian esa forma y devuelven la lista de indicadores.
    assert '"type":"ip","value"' not in prompt.replace(" ", "")
    assert "van DENTRO del objeto" in prompt
    # El modo estricto existe y exige empezar por verdict
    assert "MODO ESTRICTO" in ai_router.STRICT_ANALYST_SUFFIX
    assert '{"verdict":' in ai_router.STRICT_ANALYST_SUFFIX


# --------------------------------------------------------------------------- migración 5


def test_migracion_5_desde_v4_anade_tablas_columna_e_indice(tmp_path):
    db = tmp_path / "v4.db"
    eng = create_engine(f"sqlite:///{db.as_posix()}")
    # BD mínima en versión 4 con llm_profile sin web_search
    with eng.begin() as conn:
        conn.exec_driver_sql(
            "CREATE TABLE llm_profile (id INTEGER PRIMARY KEY, name VARCHAR NOT NULL, provider VARCHAR NOT NULL DEFAULT 'custom', "
            "api_url VARCHAR NOT NULL DEFAULT '', api_key_encrypted VARCHAR NOT NULL DEFAULT '', api_key_env VARCHAR NOT NULL DEFAULT '', "
            "model VARCHAR NOT NULL DEFAULT '', max_tokens INTEGER NOT NULL DEFAULT 2048, context_tokens INTEGER NOT NULL DEFAULT 0, "
            "timeout INTEGER NOT NULL DEFAULT 120, is_default BOOLEAN NOT NULL DEFAULT 0, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL)"
        )
        conn.exec_driver_sql(
            "INSERT INTO llm_profile (name, provider, api_url, model, created_at, updated_at) "
            "VALUES ('unsloth-local', 'custom', 'http://10.0.0.198:8888/v1', 'unsloth/NVIDIA-Nemotron-3.5-Bolt-E4B-GGUF', "
            "'2026-12-27 10:00:00', '2026-12-27 10:00:00')"
        )
        conn.exec_driver_sql("INSERT INTO llm_profile (name, provider, api_url, model, created_at, updated_at) "
                             "VALUES ('otro', 'mistral', 'https://api.mistral.ai/v1', 'm', '2026-12-27 10:00:00', '2026-12-27 10:00:00')")
        conn.exec_driver_sql("PRAGMA user_version = 4")
    applied = migrations.apply_migrations(eng)
    assert applied == [5, 6, 7, 8] and migrations.schema_version(eng) == 8
    tables = set(inspect(eng).get_table_names())
    assert {"agent_artifact", "campaign_chat_message", "access_log", "app_error", "poll_run"} <= tables
    cols = {c["name"] for c in inspect(eng).get_columns("llm_profile")}
    assert "web_search" in cols and "max_input_tokens" in cols
    with eng.connect() as conn:
        rows = dict(conn.exec_driver_sql("SELECT name, web_search FROM llm_profile").fetchall())
        assert rows["unsloth-local"] == 1 and rows["otro"] == 0
        inputs = dict(conn.exec_driver_sql("SELECT name, max_input_tokens FROM llm_profile").fetchall())
        assert inputs["unsloth-local"] == 8192 and inputs["otro"] == 0
        assert conn.exec_driver_sql("SELECT count(*) FROM agent_artifact").scalar() == 0
        assert conn.exec_driver_sql("SELECT count(*) FROM campaign_chat_message").scalar() == 0
    assert migrations.apply_migrations(eng) == []  # idempotente


def test_migracion_6_anade_max_input_tokens_y_repair_attempts(tmp_path):
    db = tmp_path / "v5.db"
    eng = create_engine(f"sqlite:///{db.as_posix()}")
    with eng.begin() as conn:
        conn.exec_driver_sql(
            "CREATE TABLE llm_profile (id INTEGER PRIMARY KEY, name VARCHAR NOT NULL, provider VARCHAR NOT NULL DEFAULT 'custom', "
            "api_url VARCHAR NOT NULL DEFAULT '', model VARCHAR NOT NULL DEFAULT '', max_tokens INTEGER NOT NULL DEFAULT 2048, "
            "context_tokens INTEGER NOT NULL DEFAULT 0, timeout INTEGER NOT NULL DEFAULT 120, is_default BOOLEAN NOT NULL DEFAULT 0, "
            "web_search BOOLEAN NOT NULL DEFAULT 0, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL)"
        )
        conn.exec_driver_sql(
            "CREATE TABLE llm_call_log (id INTEGER PRIMARY KEY, task VARCHAR NOT NULL DEFAULT '', profile VARCHAR NOT NULL DEFAULT '', "
            "provider VARCHAR NOT NULL DEFAULT '', model VARCHAR NOT NULL DEFAULT '', ms INTEGER NOT NULL DEFAULT 0, "
            "prompt_tokens_est INTEGER NOT NULL DEFAULT 0, max_tokens INTEGER NOT NULL DEFAULT 0, ok BOOLEAN NOT NULL DEFAULT 0, "
            "error VARCHAR, created_at DATETIME NOT NULL)"
        )
        conn.exec_driver_sql(
            "INSERT INTO llm_profile (name, provider, model, created_at, updated_at) VALUES "
            "('local', 'custom', 'm', '2026-12-29 10:00:00', '2026-12-29 10:00:00'), "
            "('cloud', 'mistral', 'm', '2026-12-29 10:00:00', '2026-12-29 10:00:00')"
        )
        conn.exec_driver_sql(
            "INSERT INTO llm_call_log (task, profile, provider, model, ms, prompt_tokens_est, max_tokens, ok, created_at) "
            "VALUES ('t', 'p', 'custom', 'm', 100, 10, 10, 1, '2026-12-29 10:00:00')"
        )
        conn.exec_driver_sql("PRAGMA user_version = 5")
    applied = migrations.apply_migrations(eng)
    assert applied == [6, 7, 8] and migrations.schema_version(eng) == 8
    assert {"access_log", "app_error", "poll_run"} <= set(inspect(eng).get_table_names())
    with eng.connect() as conn:
        inputs = dict(conn.exec_driver_sql("SELECT name, max_input_tokens FROM llm_profile").fetchall())
        assert inputs["local"] == 8192 and inputs["cloud"] == 0
        assert conn.exec_driver_sql("SELECT repair_attempts FROM llm_call_log").scalar() == 0
    assert migrations.apply_migrations(eng) == []


# --------------------------------------------------------------------------- robustez v0.0.0.17


def test_osint_deriva_candidatos_de_la_evidencia_si_extraccion_vacia(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path, context_tokens=4096, web_search=True)
    ch = EvidenceFakeCH(25)
    calls: list[dict] = []

    def fake_run_task(task, system, user, validators, config=None, **kwargs):
        assert task == "osint_campania"
        calls.append(json.loads(user))
        return _result(OsintReport(status="ok", queries=["q"], findings=[], known_campaigns=[],
                                   summary="nada relevante", limitations=[]), tool=True)

    monkeypatch.setattr(ai_router, "run_task", fake_run_task)
    with Session(eng) as s:
        vacio = agents.save_artifact(s, "cmp-1", "extractor_indicadores", {
            "status": "ok", "indicators": [], "behaviors": [], "evidence": [], "limitations": [],
        }, provider="unsloth-local", model="qwen")
        art = agents.run_osint("cmp-1", session=s, ch=ch, extraction_artifact=vacio,
                               allow_unavailable=False)
        payload = json.loads(art.payload)
        assert payload["status"] == "ok" and payload["provider"] == "unsloth-local"
        assert len(calls) == 1
        cands = calls[0]["indicators"]
        values = {c["value"] for c in cands}
        assert "1.2.3.4" in values and "5.6.7.8" in values
        assert "/wp-config.php.bak" in values and "ARTEX/1.0" in values
        assert any(c["type"] == "asn" for c in cands)
        assert all(c["confidence"] == 0.6 and c["suggested_ioc"] is False for c in cands)


def test_osint_sin_candidatos_ni_evidencia_guarda_skipped_sin_lanzar(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path, context_tokens=4096, web_search=True)
    with Session(eng) as s:
        vacio = agents.save_artifact(s, "cmp-1", "extractor_indicadores", {
            "status": "ok", "indicators": [], "behaviors": [], "evidence": [], "limitations": [],
        })
        # Botón OSINT (allow_unavailable=False) sin candidatos ni evidencia: skipped, no AiError
        art = agents.run_osint("cmp-1", session=s, ch=EvidenceFakeCH(0), evidence={},
                               extraction_artifact=vacio, allow_unavailable=False)
        payload = json.loads(art.payload)
        assert payload["status"] == "skipped"
        assert "Sin indicadores candidatos" in payload["reason"]
        # Extractor con error: tampoco lanza desde el botón
        err = agents.save_error_artifact(s, "cmp-1", "extractor_indicadores", "sin JSON")
        art2 = agents.run_osint("cmp-1", session=s, ch=EvidenceFakeCH(0), evidence={},
                                extraction_artifact=err, allow_unavailable=False)
        payload2 = json.loads(art2.payload)
        assert payload2["status"] == "skipped" and "Extracción falló" in payload2["reason"]


def test_extractor_reintenta_partido_por_timeout(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_SECRET_KEY", "clave-de-pruebas-suficientemente-larga")
    eng = make_db(tmp_path, context_tokens=4096, web_search=False)
    ch = EvidenceFakeCH(25)
    calls: list[dict] = []

    def fake_run_task(task, system, user, validators, config=None, **kwargs):
        payload = json.loads(user)
        calls.append(payload)
        if "events" not in payload:
            return _result(ChunkExtraction(behaviors=["agregados"], indicators=[]))
        if not payload.get("split"):
            raise AiError("El modelo en local superó el timeout de 120 s (ReadTimeout)")
        n = len(payload.get("events") or [])
        return _result(ChunkExtraction(
            indicators=[Indicator(type="ip", value="1.2.3.4", count=n,
                                  confidence=0.8, suggested_ioc=True)],
            behaviors=["ok"], evidence=[]))

    monkeypatch.setattr(ai_router, "run_task", fake_run_task)
    with Session(eng) as s:
        art = agents.run_extractor("cmp-1", session=s, ch=ch)
        payload = json.loads(art.payload)
        assert payload["status"] == "ok"
        cov = payload["coverage"]
        assert cov["splits"] == 1 and cov["chunks_failed"] == 0
        assert cov["chunks_ok"] == cov["chunks_total"]
        split_calls = [c for c in calls if c.get("split")]
        assert {c["split"] for c in split_calls} == {"a", "b"}
        assert any("reintenta partido en 2" in w for w in payload["warnings"])
        ip = next(i for i in payload["indicators"] if i["value"] == "1.2.3.4")
        assert ip["count"] == 25  # las dos mitades conservan sus eventos


def test_text_pipeline_reintenta_partido_por_timeout(monkeypatch):
    calls: list[str] = []

    def fake_chain(profiles, task, system, user, **kwargs):
        calls.append(user)
        if user.startswith("PARCIALES:"):
            return {"text": "fusion-final"}
        if "(parte a)" in user:
            return {"text": "A"}
        if "(parte b)" in user:
            return {"text": "B"}
        raise registry._ai_error("El modelo en local superó el timeout de 60 s")

    monkeypatch.setattr(registry, "_call_chain_once", fake_chain)
    res = registry._run_text_pipeline(
        [], "consulta_adhoc", system="sys", parts=["línea de contexto\n" * 120],
        part_header=None, temperature=0.1, think=False, session=None, on_progress=None,
        should_stop=None,
    )
    assert res["text"] == "fusion-final"
    pipe = res["pipeline"]
    assert pipe["splits"] == 1 and pipe["failed"] == 0 and pipe["parts"] == 1
    assert any("reintenta partida en 2" in w for w in pipe["warnings"])
    assert len(calls) == 4  # 1 fallo + 2 mitades + 1 fusión
