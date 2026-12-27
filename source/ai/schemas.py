"""Salida obligatoria de la IA, venga de donde venga (validación Pydantic)."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, field_validator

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


class FrameworkMatch(BaseModel):
    matches: list[str] = Field(default_factory=list)
    evidence: str = ""

    @field_validator("matches", mode="before")
    @classmethod
    def _matches(cls, value: Any) -> list[str]:
        return _clean_str_list(value)

    @field_validator("evidence", mode="before")
    @classmethod
    def _evidence(cls, value: Any) -> str:
        return "" if value is None else str(value).strip()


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
        return "" if value is None else str(value).strip()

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
        return "" if value is None else str(value).strip()

    @field_validator("recommended_actions", mode="before")
    @classmethod
    def _actions(cls, value: Any) -> list[str]:
        return _clean_str_list(value)


class TriageSummary(BaseModel):
    campaign_id: str
    priority: int  # 1 (máx) a 5
    one_liner: str

    @field_validator("campaign_id", mode="before")
    @classmethod
    def _cid(cls, value: Any) -> str:
        return str(value or "").strip()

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

    @field_validator("one_liner", mode="before")
    @classmethod
    def _one_liner(cls, value: Any) -> str:
        return "" if value is None else str(value).strip()
