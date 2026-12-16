"""Stable, frontend-facing response schemas for the public demo API."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict

from agents.schemas import Classification, Confidence, MitreTechnique, Severity


class AlertSummary(BaseModel):
    """Safe summary of a synthetic alert; excludes raw Wazuh payloads."""

    alert_id: str
    timestamp: datetime
    source: str
    rule_id: str
    rule_name: str
    severity: int
    source_ip: str | None = None
    destination_ip: str | None = None
    username: str | None = None
    hostname: str | None = None
    event_type: str

    model_config = ConfigDict(extra="ignore")


class TriageResponse(BaseModel):
    alert_id: str
    classification: Classification
    severity: Severity
    risk_score: int
    confidence: Confidence
    summary: str
    evidence: list[str]
    correlated_events: list[str]
    mitre_attack: list[MitreTechnique]
    recommended_actions: list[str]
    escalate_to_n2: bool
    escalation_reason: str | None
    missing_information: list[str]


class HealthResponse(BaseModel):
    status: str
    service: str
