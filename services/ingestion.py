"""
services/ingestion.py — FASE 2

Ingestão e normalização de alertas.

Fluxo: dict bruto -> validação Pydantic (SecurityAlert) -> persistência em
Alert (SQLAlchemy), idempotente (não duplica alert_id já existente).
"""

from __future__ import annotations

from pydantic import ValidationError
from sqlalchemy.orm import Session

from agents.schemas import SecurityAlert
from database.models import Alert as AlertModel


class NormalizationError(Exception):
    """Levantado quando um alerta bruto não passa na validação do schema."""


def normalize_alert(raw: dict) -> SecurityAlert:
    """Valida e normaliza um alerta bruto usando o schema Pydantic.
    Nunca preenche campos em falta com valores inventados — deixa o
    ValidationError propagar como NormalizationError."""
    if not isinstance(raw, dict):
        raise NormalizationError("Alert payload must be a JSON object")
    try:
        return SecurityAlert(**raw)
    except ValidationError as exc:
        raise NormalizationError(f"Alert failed normalization: {exc}") from exc


def ingest_alert(session: Session, raw: dict) -> AlertModel:
    """Normaliza um alerta bruto e persiste-o na base de dados.
    Idempotente: se o alert_id já existir, devolve a linha existente em vez
    de criar duplicado (evita violar a constraint unique testada na Fase 1)."""
    alert = normalize_alert(raw)

    existing = session.query(AlertModel).filter_by(alert_id=alert.alert_id).one_or_none()
    if existing is not None:
        return existing

    known_columns = {c.name for c in AlertModel.__table__.columns}
    data = {k: v for k, v in alert.model_dump().items() if k in known_columns}
    row = AlertModel(**data)
    session.add(row)
    session.flush()
    return row


def ingest_all(session: Session, raw_alerts: list[dict]) -> list[AlertModel]:
    """Ingere uma lista de alertas brutos. Alertas inválidos são reportados
    via NormalizationError e a ingestão para nesse ponto (falha explícita,
    não ingestão parcial silenciosa)."""
    return [ingest_alert(session, raw) for raw in raw_alerts]
