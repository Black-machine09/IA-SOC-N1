"""
database/models.py

Modelos ORM (SQLAlchemy 2.0 style). Espelham os schemas Pydantic em
agents/schemas.py, mas são responsáveis por persistência, não por validação
de negócio — a validação acontece na camada Pydantic antes de chegar aqui.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Alert(Base):
    """Alerta persistido, tal como recebido/normalizado (PROMPT secção 4)."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    source: Mapped[str] = mapped_column(String(128))
    rule_id: Mapped[str] = mapped_column(String(64))
    rule_name: Mapped[str] = mapped_column(String(256))
    severity: Mapped[int] = mapped_column(Integer)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    destination_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(128), nullable=True)
    event_type: Mapped[str] = mapped_column(String(128))
    raw_log: Mapped[str] = mapped_column(Text)
    wazuh_rule_level: Mapped[int | None] = mapped_column(Integer, nullable=True)
    raw_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    cases: Mapped[list["Case"]] = relationship(back_populates="alert")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Alert {self.alert_id} sev={self.severity} type={self.event_type}>"


class Case(Base):
    """Caso de investigação criado a partir de um TriageResult (PROMPT secção 16)."""

    __tablename__ = "cases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    alert_id: Mapped[str] = mapped_column(ForeignKey("alerts.alert_id"))

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    classification: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), default="NEW")

    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    confidence: Mapped[str] = mapped_column(String(16), default="LOW")
    summary: Mapped[str] = mapped_column(Text, default="")

    evidence: Mapped[list] = mapped_column(JSON, default=list)
    correlated_events: Mapped[list] = mapped_column(JSON, default=list)
    mitre_attack: Mapped[list] = mapped_column(JSON, default=list)
    recommendations: Mapped[list] = mapped_column(JSON, default=list)
    missing_information: Mapped[list] = mapped_column(JSON, default=list)

    escalation_reason: Mapped[str | None] = mapped_column(Text, nullable=True)

    alert: Mapped["Alert"] = relationship(back_populates="cases")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Case {self.case_id} status={self.status} class={self.classification}>"


class AuditLog(Base):
    """Registo de auditoria (PROMPT secção 18). Nunca deve conter API keys/secrets —
    isso é responsabilidade de quem chama log_action(), validado em services/."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    alert_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    action: Mapped[str] = mapped_column(String(64))
    tool: Mapped[str | None] = mapped_column(String(64), nullable=True)
    result: Mapped[str] = mapped_column(Text, default="")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<AuditLog {self.action} alert={self.alert_id}>"
