"""
services/case_manager.py — FASE 6

Gestão de casos de investigação (PROMPT original secção 16). Um caso é
criado a partir de um TriageResult já produzido pelo SOCTriageAgent.

Transições de estado permitidas (validadas — nunca um salto arbitrário):
    NEW -> TRIAGING -> ESCALATED -> RESOLVED -> CLOSED
    TRIAGING -> RESOLVED -> CLOSED   (caso não escalado)
"""

from __future__ import annotations

import uuid

from sqlalchemy.orm import Session

from agents.schemas import CaseStatus, TriageResult
from database.models import Case

_ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "NEW": {"TRIAGING", "CLOSED"},
    "TRIAGING": {"ESCALATED", "RESOLVED", "CLOSED"},
    "ESCALATED": {"RESOLVED", "CLOSED"},
    "RESOLVED": {"CLOSED"},
    "CLOSED": set(),
}


class InvalidStatusTransition(Exception):
    pass


def create_case(session: Session, triage_result: TriageResult) -> Case:
    """Cria um caso a partir de um TriageResult. Estado inicial: NEW, exceto
    quando o resultado já recomenda escalar, caso em que arranca em
    TRIAGING (reflete que já passou pela triagem N1 automatizada)."""
    case_id = f"CASE-{uuid.uuid4().hex[:8].upper()}"
    initial_status = CaseStatus.TRIAGING.value if triage_result.escalate_to_n2 else CaseStatus.NEW.value

    case = Case(
        case_id=case_id,
        alert_id=triage_result.alert_id,
        classification=triage_result.classification.value,
        severity=triage_result.severity.value,
        status=initial_status,
        risk_score=triage_result.risk_score,
        confidence=triage_result.confidence.value,
        summary=triage_result.summary,
        evidence=triage_result.evidence,
        correlated_events=triage_result.correlated_events,
        mitre_attack=[t.model_dump() for t in triage_result.mitre_attack],
        recommendations=triage_result.recommended_actions,
        missing_information=triage_result.missing_information,
        escalation_reason=triage_result.escalation_reason,
    )
    session.add(case)
    session.flush()

    if triage_result.escalate_to_n2:
        update_status(session, case.case_id, CaseStatus.ESCALATED.value)

    return case


def get_case(session: Session, case_id: str) -> Case | None:
    return session.query(Case).filter_by(case_id=case_id).one_or_none()


def get_case_for_alert(session: Session, alert_id: str) -> Case | None:
    """Caso mais recente criado para um alerta, se existir."""
    return (
        session.query(Case)
        .filter_by(alert_id=alert_id)
        .order_by(Case.id.desc())
        .first()
    )


def update_status(session: Session, case_id: str, new_status: str) -> Case:
    case = get_case(session, case_id)
    if case is None:
        raise ValueError(f"Case {case_id} not found")

    allowed = _ALLOWED_TRANSITIONS.get(case.status, set())
    if new_status not in allowed:
        raise InvalidStatusTransition(
            f"Cannot transition case {case_id} from {case.status} to {new_status}. "
            f"Allowed: {sorted(allowed) or 'none (terminal state)'}"
        )

    case.status = new_status
    session.flush()
    return case
