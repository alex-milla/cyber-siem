"""Salida obligatoria de la IA, venga de donde venga (validación Pydantic)."""
from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

VERDICTS = (
    "malicious_scan",
    "brute_force",
    "credential_stuffing",
    "recon",
    "benign",
    "unknown",
)
SEVERITIES = ("baja", "media", "alta", "critica")
FP_RISKS = ("bajo", "medio", "alto")

_SEVERITY_ALIASES = {
    "low": "baja",
    "medium": "media",
    "high": "alta",
    "critical": "critica",
    "critica": "critica",
    "crítica": "critica",
}
_FP_ALIASES = {"low": "bajo", "medium": "medio", "high": "alto"}


def _as_text(value: Any, max_len: int = 4000) -> str:
    """Convierte un valor (str, lista, dict, número) en texto razonable para modelos pequeños."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()[:max_len]
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, dict):
        for key in ("text", "content", "value", "summary", "evidence", "result"):
            if value.get(key) is not None:
                return _as_text(value.get(key), max_len)
        try:
            return json.dumps(value, ensure_ascii=False)[:max_len]
        except (TypeError, ValueError):
            return str(value)[:max_len]
    if isinstance(value, (list, tuple, set)):
        parts = [_as_text(item, max_len) for item in value]
        return "; ".join(p for p in parts if p)[:max_len]
    return str(value).strip()[:max_len]


def _clean_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple, set)):
        return [str(value)]
    out: list[str] = []
    for item in value:
        text = str(item).strip()
        if text and text not in out:
            out.append(text)
    return out


def _conf(value: Any, default: float = 0.0) -> float:
    if value is None or value == "":
        return float(default)
    if isinstance(value, str):
        value = value.strip().rstrip("%")
    try:
        number = float(value)
    except (TypeError, ValueError):
        return float(default)
    if number < 0:
        return 0.0
    if 1.0 < number <= 100.0:
        number = number / 100.0
    return max(0.0, min(1.0, number))


def _to_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value or "").strip().lower()
    return text in ("1", "true", "yes", "si", "sí", "on", "verified")


def _coerce_list(value: Any, cls: type[BaseModel]) -> list[Any]:
    """Convierte listas de dicts/instancias en modelos, descartando entradas inválidas."""
    if value is None:
        return []
    if isinstance(value, (dict, str)):
        value = [value]
    if not isinstance(value, (list, tuple, set)):
        return []
    out: list[Any] = []
    for item in value:
        if isinstance(item, cls):
            out.append(item)
            continue
        if isinstance(item, dict):
            try:
                out.append(cls.model_validate(item))
            except ValidationError:
                continue
        elif isinstance(item, BaseModel):
            try:
                out.append(cls.model_validate(item.model_dump()))
            except ValidationError:
                continue
    return out


def _clean_strings(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple, set)):
        return []
    out: list[str] = []
    for item in value:
        if isinstance(item, dict):
            text = str(item.get("text") or item.get("value") or item.get("title") or "").strip()
        else:
            text = str(item).strip()
        if text and text not in out:
            out.append(text[:1000])
    return out


def _indicator_type(value: Any) -> str:
    text = str(value or "other").strip().lower().replace("-", "_").replace(" ", "_")
    aliases = {
        "ipv4": "ip", "ip_address": "ip", "address": "ip", "ipv6": "ip",
        "url_path": "path", "url": "path", "uri": "path", "endpoint": "path",
        "ua": "user_agent", "useragent": "user_agent", "user-agent": "user_agent",
        "as": "asn", "autonomous_system": "asn", "host": "domain", "fqdn": "domain",
        "http_method": "method", "verb": "method", "country_code": "country",
    }
    return aliases.get(text, text)[:40]


class Indicator(BaseModel):
    type: str = "other"
    value: str = ""
    role: str = "unknown"
    count: int = 0
    first_seen: str = ""
    last_seen: str = ""
    confidence: float = 0.0
    source: str = "logs"
    tags: list[str] = Field(default_factory=list)
    suggested_ioc: bool = False
    notes: str = ""

    @field_validator("type", mode="before")
    @classmethod
    def _type(cls, value: Any) -> str:
        return _indicator_type(value)

    @field_validator("value", mode="before")
    @classmethod
    def _value(cls, value: Any) -> str:
        return _as_text(value, 1000)

    @field_validator("role", "notes", "source", mode="before")
    @classmethod
    def _text(cls, value: Any) -> str:
        return _as_text(value, 2000)

    @field_validator("count", mode="before")
    @classmethod
    def _count(cls, value: Any) -> int:
        try:
            return max(0, int(float(str(value).replace(",", "").strip() or 0)))
        except (TypeError, ValueError):
            return 0

    @field_validator("first_seen", "last_seen", mode="before")
    @classmethod
    def _seen(cls, value: Any) -> str:
        return _as_text(value, 80)

    @field_validator("confidence", mode="before")
    @classmethod
    def _confidence(cls, value: Any) -> float:
        return _conf(value)

    @field_validator("tags", mode="before")
    @classmethod
    def _tags(cls, value: Any) -> list[str]:
        return _clean_strings(value)

    @field_validator("suggested_ioc", mode="before")
    @classmethod
    def _suggested(cls, value: Any) -> bool:
        return _to_bool(value)


class EvidenceItem(BaseModel):
    claim: str = ""
    evidence: str = ""
    confidence: float = 0.0
    source: str = "logs"

    @field_validator("claim", "evidence", "source", mode="before")
    @classmethod
    def _texts(cls, value: Any) -> str:
        return _as_text(value, 4000)

    @field_validator("confidence", mode="before")
    @classmethod
    def _confidence(cls, value: Any) -> float:
        return _conf(value)


class OsintFinding(BaseModel):
    indicator: str = ""
    query: str = ""
    summary: str = ""
    source_url: str = ""
    source_title: str = ""
    date: str = ""
    known_campaign: str = ""
    confidence: float = 0.0
    verified: bool = False

    @field_validator("indicator", "query", "summary", "source_url", "source_title", "date", "known_campaign", mode="before")
    @classmethod
    def _texts(cls, value: Any) -> str:
        return _as_text(value, 3000)

    @field_validator("confidence", mode="before")
    @classmethod
    def _confidence(cls, value: Any) -> float:
        return _conf(value)

    @field_validator("verified", mode="before")
    @classmethod
    def _verified(cls, value: Any) -> bool:
        return _to_bool(value)

    @field_validator("verified")
    @classmethod
    def _verified_requires_url(cls, value: bool, info: Any) -> bool:
        url = str(info.data.get("source_url") or "").strip()
        return bool(value) and bool(url)


class OsintCampaign(BaseModel):
    name: str = ""
    confidence: float = 0.0
    evidence: str = ""
    source_url: str = ""

    @field_validator("name", "evidence", "source_url", mode="before")
    @classmethod
    def _texts(cls, value: Any) -> str:
        return _as_text(value, 2000)

    @field_validator("confidence", mode="before")
    @classmethod
    def _confidence(cls, value: Any) -> float:
        return _conf(value)


class MitreDetail(BaseModel):
    id: str = ""
    tactic: str = ""
    evidence: str = ""

    @field_validator("id", "tactic", "evidence", mode="before")
    @classmethod
    def _texts(cls, value: Any) -> str:
        return _as_text(value, 2000)


class IocCandidate(BaseModel):
    type: str = "other"
    value: str = ""
    confidence: float = 0.0
    reason: str = ""

    @field_validator("type", mode="before")
    @classmethod
    def _type(cls, value: Any) -> str:
        return _indicator_type(value)

    @field_validator("value", "reason", mode="before")
    @classmethod
    def _texts(cls, value: Any) -> str:
        return _as_text(value, 1000)

    @field_validator("confidence", mode="before")
    @classmethod
    def _confidence(cls, value: Any) -> float:
        return _conf(value)


class ChunkExtraction(BaseModel):
    """Salida del agente extractor para un trozo de logs."""

    summary: str = ""
    indicators: list[Indicator] = Field(default_factory=list)
    behaviors: list[str] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)

    @field_validator("summary", mode="before")
    @classmethod
    def _summary(cls, value: Any) -> str:
        return _as_text(value, 2000)

    @field_validator("indicators", mode="before")
    @classmethod
    def _indicators(cls, value: Any) -> list[Indicator]:
        return _coerce_list(value, Indicator)

    @field_validator("behaviors", "limitations", mode="before")
    @classmethod
    def _strings(cls, value: Any) -> list[str]:
        return _clean_strings(value)

    @field_validator("evidence", mode="before")
    @classmethod
    def _evidence(cls, value: Any) -> list[EvidenceItem]:
        return _coerce_list(value, EvidenceItem)


class OsintReport(BaseModel):
    """Salida del agente OSINT (búsqueda web)."""

    status: str = "ok"
    queries: list[str] = Field(default_factory=list)
    findings: list[OsintFinding] = Field(default_factory=list)
    known_campaigns: list[OsintCampaign] = Field(default_factory=list)
    summary: str = ""
    limitations: list[str] = Field(default_factory=list)

    @field_validator("status", "summary", mode="before")
    @classmethod
    def _texts(cls, value: Any) -> str:
        return _as_text(value, 4000)

    @field_validator("queries", "limitations", mode="before")
    @classmethod
    def _strings(cls, value: Any) -> list[str]:
        return _clean_strings(value)

    @field_validator("findings", mode="before")
    @classmethod
    def _findings(cls, value: Any) -> list[OsintFinding]:
        return _coerce_list(value, OsintFinding)

    @field_validator("known_campaigns", mode="before")
    @classmethod
    def _campaigns(cls, value: Any) -> list[OsintCampaign]:
        return _coerce_list(value, OsintCampaign)


class ChatTable(BaseModel):
    """Tabla de datos estructurada que el agente de chat puede devolver a petición."""

    title: str = ""
    columns: list[str] = Field(default_factory=list)
    rows: list[list[str]] = Field(default_factory=list)

    @field_validator("title", mode="before")
    @classmethod
    def _title(cls, value: Any) -> str:
        return _as_text(value, 200)

    @field_validator("columns", mode="before")
    @classmethod
    def _columns(cls, value: Any) -> list[str]:
        cols = _clean_strings(value)[:30]
        return [_as_text(c, 200) for c in cols]

    @field_validator("rows", mode="before")
    @classmethod
    def _rows(cls, value: Any) -> list[list[str]]:
        out: list[list[str]] = []
        if not isinstance(value, list):
            return out
        for row in value[:200]:
            if isinstance(row, dict):
                # dict -> lista en el orden de las columnas si cuadra
                row = list(row.values())
            if not isinstance(row, list):
                row = [row]
            out.append([_as_text(cell, 500) for cell in row[:30]])
        return out


class ChatReply(BaseModel):
    """Respuesta del agente de chat de campaña."""

    answer: str = ""
    contradicts_previous: bool = False
    correction_note: str = ""
    sources: list[str] = Field(default_factory=list)
    data_table: ChatTable | None = None

    @field_validator("answer", "correction_note", mode="before")
    @classmethod
    def _texts(cls, value: Any) -> str:
        return _as_text(value, 12000)

    @field_validator("contradicts_previous", mode="before")
    @classmethod
    def _contradicts(cls, value: Any) -> bool:
        return _to_bool(value)

    @field_validator("sources", mode="before")
    @classmethod
    def _sources(cls, value: Any) -> list[str]:
        return _clean_strings(value)

    @field_validator("data_table", mode="before")
    @classmethod
    def _table(cls, value: Any) -> Any:
        # Acepta None/vacío/dict con columnas+filas; tablas sin columnas se ignoran.
        if value is None or value == {} or value == "":
            return None
        if isinstance(value, dict) and not (value.get("columns") or value.get("rows")):
            return None
        return value


class FrameworkMatch(BaseModel):
    matches: list[str] = Field(default_factory=list)
    evidence: str = ""

    @model_validator(mode="before")
    @classmethod
    def _coerce_shape(cls, value: Any) -> Any:
        """Los modelos pequeños devuelven a veces un string o una lista en vez del objeto."""
        if value is None:
            return {}
        if isinstance(value, FrameworkMatch):
            return value
        if isinstance(value, str):
            text = value.strip()
            return {"matches": [text] if text else [], "evidence": ""}
        if isinstance(value, (list, tuple, set)):
            return {"matches": list(value), "evidence": ""}
        if isinstance(value, dict):
            data = dict(value)
            if "matches" not in data and "evidence" not in data:
                # {"ARTEX": "evidencia..."} o similar: usar claves/valores como pistas
                values: list[str] = []
                for key, item in data.items():
                    if isinstance(item, str) and item.strip():
                        values.append(str(key).strip() if str(key).strip() else item.strip())
                    elif item:
                        values.append(str(key).strip())
                return {"matches": [v for v in values if v], "evidence": ""}
            if not isinstance(data.get("matches"), (list, tuple, set, str)) and data.get("matches") is not None:
                data["matches"] = [data["matches"]]
            return data
        return {"matches": [str(value)], "evidence": ""}

    @field_validator("matches", mode="before")
    @classmethod
    def _matches(cls, value: Any) -> list[str]:
        if isinstance(value, str):
            return [value.strip()] if value.strip() else []
        return _clean_str_list(value)

    @field_validator("evidence", mode="before")
    @classmethod
    def _evidence(cls, value: Any) -> str:
        return _as_text(value, 4000)


class CampaignAnalysis(BaseModel):
    verdict: str  # malicious_scan | brute_force | credential_stuffing | recon | benign | unknown
    confidence: float = Field(ge=0, le=1)
    campaign_type: str
    framework_similarity: FrameworkMatch = Field(default_factory=FrameworkMatch)
    mitre_attack: list[str] = Field(default_factory=list)
    severity: str  # baja | media | alta | critica
    narrative: str
    recommended_actions: list[str] = Field(default_factory=list)
    false_positive_risk: str  # bajo | medio | alto
    # --- Informe ampliado (v0.0.0.9, opcional para compatibilidad con análisis viejos)
    summary: str = ""
    indicators: list[Indicator] = Field(default_factory=list)
    observed_evidence: list[EvidenceItem] = Field(default_factory=list)
    known_campaigns: list[OsintCampaign] = Field(default_factory=list)
    osint_findings: list[OsintFinding] = Field(default_factory=list)
    mitre_details: list[MitreDetail] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    ioc_candidates: list[IocCandidate] = Field(default_factory=list)
    hunting_ideas: list[str] = Field(default_factory=list)
    osint_status: str = ""
    coverage: dict[str, Any] = Field(default_factory=dict)
    # Informe de respaldo determinista (v0.0.0.14) si el analista IA no devuelve JSON válido
    analysis_fallback: bool = False
    fallback_reason: str = ""

    @field_validator("verdict", mode="before")
    @classmethod
    def _verdict(cls, value: Any) -> str:
        text = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
        if text not in VERDICTS:
            raise ValueError(f"verdict no permitido: {value!r} (usa {', '.join(VERDICTS)})")
        return text

    @field_validator("confidence", mode="before")
    @classmethod
    def _confidence(cls, value: Any) -> float:
        if isinstance(value, str):
            value = value.strip().rstrip("%")
        try:
            number = float(value)
        except (TypeError, ValueError):
            raise ValueError(f"confidence no numérica: {value!r}")
        # Algunos modelos devuelven 0-100 en vez de 0-1
        if 1.0 < number <= 100.0:
            number = number / 100.0
        if number < 0 or number > 1:
            raise ValueError(f"confidence fuera de rango: {value!r}")
        return number

    @field_validator("campaign_type", mode="before")
    @classmethod
    def _campaign_type(cls, value: Any) -> str:
        return _as_text(value, 200)

    @field_validator("severity", mode="before")
    @classmethod
    def _severity(cls, value: Any) -> str:
        text = str(value or "").strip().lower()
        text = _SEVERITY_ALIASES.get(text, text)
        if text not in SEVERITIES:
            raise ValueError(f"severity no válida: {value!r} (usa {', '.join(SEVERITIES)})")
        return text

    @field_validator("false_positive_risk", mode="before")
    @classmethod
    def _fp_risk(cls, value: Any) -> str:
        text = str(value or "").strip().lower()
        text = _FP_ALIASES.get(text, text)
        if text not in FP_RISKS:
            raise ValueError(f"false_positive_risk no válido: {value!r} (usa {', '.join(FP_RISKS)})")
        return text

    @field_validator("mitre_attack", mode="before")
    @classmethod
    def _mitre(cls, value: Any) -> list[str]:
        return _clean_str_list(value)

    @field_validator("narrative", mode="before")
    @classmethod
    def _narrative(cls, value: Any) -> str:
        return _as_text(value, 20000)

    @field_validator("recommended_actions", "limitations", "hunting_ideas", mode="before")
    @classmethod
    def _actions(cls, value: Any) -> list[str]:
        return _clean_str_list(value)

    @field_validator("summary", "osint_status", mode="before")
    @classmethod
    def _summary(cls, value: Any) -> str:
        return _as_text(value, 4000)

    @field_validator("fallback_reason", mode="before")
    @classmethod
    def _fallback_reason(cls, value: Any) -> str:
        return _as_text(value, 2000)

    @field_validator("indicators", mode="before")
    @classmethod
    def _indicators(cls, value: Any) -> list[Indicator]:
        return _coerce_list(value, Indicator)

    @field_validator("observed_evidence", mode="before")
    @classmethod
    def _evidence(cls, value: Any) -> list[EvidenceItem]:
        return _coerce_list(value, EvidenceItem)

    @field_validator("known_campaigns", mode="before")
    @classmethod
    def _known_campaigns(cls, value: Any) -> list[OsintCampaign]:
        return _coerce_list(value, OsintCampaign)

    @field_validator("osint_findings", mode="before")
    @classmethod
    def _osint_findings(cls, value: Any) -> list[OsintFinding]:
        return _coerce_list(value, OsintFinding)

    @field_validator("mitre_details", mode="before")
    @classmethod
    def _mitre_details(cls, value: Any) -> list[MitreDetail]:
        return _coerce_list(value, MitreDetail)

    @field_validator("ioc_candidates", mode="before")
    @classmethod
    def _ioc_candidates(cls, value: Any) -> list[IocCandidate]:
        return _coerce_list(value, IocCandidate)

    @field_validator("coverage", mode="before")
    @classmethod
    def _coverage(cls, value: Any) -> dict[str, Any]:
        return dict(value) if isinstance(value, dict) else {}


class TriageSummary(BaseModel):
    campaign_id: str
    priority: int  # 1 (máx) a 5
    one_liner: str

    @field_validator("campaign_id", mode="before")
    @classmethod
    def _cid(cls, value: Any) -> str:
        return _as_text(value, 200)

    @field_validator("one_liner", mode="before")
    @classmethod
    def _one_liner_text(cls, value: Any) -> str:
        return _as_text(value, 1000)

    @field_validator("priority", mode="before")
    @classmethod
    def _priority(cls, value: Any) -> int:
        try:
            number = int(value)
        except (TypeError, ValueError):
            raise ValueError(f"priority no válida: {value!r}")
        if number < 1 or number > 5:
            raise ValueError(f"priority fuera de rango (1..5): {value!r}")
        return number
