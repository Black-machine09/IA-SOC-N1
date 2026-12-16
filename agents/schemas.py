"""
agents/schemas.py

Contratos de dados (Pydantic) usados em todo o pipeline de triage.
Estes modelos são a "fonte da verdade" — qualquer módulo que precise de
validar ou serializar dados de alertas, casos ou resultados de triage
deve importar daqui, e não redefinir campos noutro sítio.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field, field_validator


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @staticmethod
    def from_score(score: int) -> "Severity":
        """Mapeia o risk_score (0-100) determinístico para uma faixa de severidade.
        Ver PROMPT secção 8 — este mapeamento nunca é decidido pelo LLM."""
        if score < 0 or score > 100:
            raise ValueError("risk_score deve estar entre 0 e 100")
        if score <= 29:
            return Severity.LOW
        if score <= 59:
            return Severity.MEDIUM
        if score <= 79:
            return Severity.HIGH
        return Severity.CRITICAL


class Classification(str, Enum):
    TRUE_POSITIVE = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    SUSPICIOUS = "SUSPICIOUS"
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"


class Confidence(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class CaseStatus(str, Enum):
    NEW = "NEW"
    TRIAGING = "TRIAGING"
    ESCALATED = "ESCALATED"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"


class EvidenceStatus(str, Enum):
    """Usado sempre que uma ferramenta não encontra dado real —
    nunca preenchido com um valor inventado. Ver PROMPT secção 6."""
    EVIDENCE_NOT_AVAILABLE = "EVIDENCE_NOT_AVAILABLE"
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"


# ---------------------------------------------------------------------------
# Alert
# ---------------------------------------------------------------------------

class SecurityAlert(BaseModel):
    """Alerta normalizado, tal como especificado no PROMPT secção 4.
    Extensível: novos campos devem ter default para não quebrar alertas antigos."""

    alert_id: str
    timestamp: datetime
    source: str
    rule_id: str
    rule_name: str
    severity: int = Field(ge=0, le=100)
    source_ip: str | None = None
    destination_ip: str | None = None
    username: str | None = None
    hostname: str | None = None
    event_type: str
    raw_log: str
    wazuh_rule_level: int | None = Field(default=None, ge=0, le=15)
    raw_payload: dict | None = None

    model_config = {"extra": "allow"}  # extensibilidade sem quebrar o schema

    @field_validator("alert_id", "rule_id", "event_type")
    @classmethod
    def not_blank(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("campo não pode estar vazio")
        return v


# ---------------------------------------------------------------------------
# MITRE ATT&CK
# ---------------------------------------------------------------------------

class MitreTechnique(BaseModel):
    technique_id: str
    name: str
    tactic: str
    evidence: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Risk Engine
# ---------------------------------------------------------------------------

class RiskFactor(BaseModel):
    """Um fator individual que contribuiu para o risk_score, com o seu peso —
    permite ao agente/analista auditar exatamente como o número foi calculado."""

    name: str
    points: int
    reason: str


class RiskResult(BaseModel):
    score: int = Field(ge=0, le=100)
    severity: Severity
    factors: list[RiskFactor]


# ---------------------------------------------------------------------------
# Triage Result
# ---------------------------------------------------------------------------

class TriageResult(BaseModel):
    """Output final do pipeline, conforme PROMPT secção 13."""

    alert_id: str
    classification: Classification
    severity: Severity
    risk_score: int = Field(ge=0, le=100)
    confidence: Confidence
    summary: str
    evidence: list[str] = Field(default_factory=list)
    correlated_events: list[str] = Field(default_factory=list)
    mitre_attack: list[MitreTechnique] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    escalate_to_n2: bool
    escalation_reason: str | None = None
    missing_information: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Case Management
# ---------------------------------------------------------------------------

class SecurityCase(BaseModel):
    """Modelo Pydantic espelhando a tabela `cases` (ver database/models.py).
    Populado a partir de um TriageResult."""

    case_id: str
    alert_id: str
    created_at: datetime
    classification: Classification
    severity: Severity
    status: CaseStatus = CaseStatus.NEW
    evidence: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    escalation_reason: str | None = None
