"""
tests/test_triage.py — FASE 9

Testes de ponta a ponta do SOCTriageAgent para os 6 cenários de
demonstração exigidos, usando o MockLLMProvider (laboratório 100% offline).
"""

from __future__ import annotations

from agents.schemas import Classification, Confidence, Severity
from agents.soc_agent import AlertNotFoundError, SOCTriageAgent
from database.models import AuditLog, Case
from providers.mock import MockLLMProvider
from services.classification import classify
from services.correlation import CorrelationResult
from services.enrichment import EnrichmentResult


def _run(alert_id, session=None):
    return SOCTriageAgent(llm_provider=MockLLMProvider()).run_triage(alert_id, session=session)


def test_brute_force():
    result = _run("ALERT-1001")
    assert result.classification == Classification.TRUE_POSITIVE
    assert result.severity == Severity.HIGH
    assert any(t.technique_id == "T1110" for t in result.mitre_attack)
    assert result.escalate_to_n2 is True


def test_successful_login_after_bruteforce():
    plain = _run("ALERT-1001")
    escalated = _run("ALERT-1002")
    assert escalated.risk_score > plain.risk_score
    assert escalated.severity == Severity.CRITICAL
    assert escalated.classification == Classification.TRUE_POSITIVE
    assert any(t.technique_id == "T1078" for t in escalated.mitre_attack)


def test_powershell():
    result = _run("ALERT-1003")
    assert any(t.technique_id == "T1059.001" for t in result.mitre_attack)
    assert result.classification == Classification.TRUE_POSITIVE


def test_impossible_travel():
    result = _run("ALERT-1004")
    # Anómalo mas sem corroboração forte (sem threat intel nos IPs) -> SUSPICIOUS, não TRUE_POSITIVE
    assert result.classification == Classification.SUSPICIOUS
    assert any(t.technique_id == "T1078" for t in result.mitre_attack)


def test_port_scan():
    result = _run("ALERT-1005")
    assert any(t.technique_id == "T1046" for t in result.mitre_attack)
    assert result.classification in (Classification.SUSPICIOUS, Classification.TRUE_POSITIVE)


def test_false_positive():
    """Cenário 6, OBRIGATÓRIO: o agente não pode classificar tudo como ataque."""
    result = _run("ALERT-1006")
    assert result.classification == Classification.FALSE_POSITIVE
    assert result.confidence == Confidence.HIGH
    assert result.escalate_to_n2 is False


def test_insufficient_data_when_no_evidence_at_all():
    """Sem nenhum evento correlacionado e sem nenhum contexto disponível,
    o resultado tem de ser INSUFFICIENT_DATA — nunca uma classificação
    inventada a partir do nada."""
    fake_alert = {
        "alert_id": "ALERT-EMPTY",
        "event_type": "unknown",
        "raw_log": "no data",
        "source_ip": None,
        "destination_ip": None,
        "username": None,
        "hostname": None,
        "severity": 0,
        "rule_name": "unknown",
        "source": "unknown",
    }
    empty_correlation = CorrelationResult(event_count=0, chain=[])
    empty_enrichment = EnrichmentResult()
    from services.risk_engine import calculate_risk

    risk = calculate_risk(fake_alert, empty_correlation, empty_enrichment)
    classification, confidence, missing = classify(fake_alert, risk, empty_correlation, empty_enrichment)

    assert classification == Classification.INSUFFICIENT_DATA
    assert confidence == Confidence.LOW
    assert len(missing) > 0


def test_agent_raises_for_unknown_alert_id():
    try:
        _run("ALERT-DOES-NOT-EXIST")
        assert False, "deveria ter levantado AlertNotFoundError"
    except AlertNotFoundError:
        pass


def test_never_invents_mitre_without_evidence():
    """Regra crítica do PROMPT original: nenhuma técnica MITRE sem
    evidência real por trás."""
    for aid in ["ALERT-1001", "ALERT-1002", "ALERT-1003", "ALERT-1004", "ALERT-1005", "ALERT-1006"]:
        result = _run(aid)
        for t in result.mitre_attack:
            assert len(t.evidence) > 0, f"{aid}: técnica {t.technique_id} sem evidência"


def test_agent_persists_case_and_audit_log_when_session_provided(db_session_factory=None):
    from database.database import SessionLocal

    session = SessionLocal()
    try:
        result = _run("ALERT-1001", session=session)
        session.commit()

        case = session.query(Case).filter_by(alert_id="ALERT-1001").one_or_none()
        assert case is not None
        assert case.classification == result.classification.value

        logs = session.query(AuditLog).filter_by(alert_id="ALERT-1001").all()
        actions = {log.action for log in logs}
        assert {"TRIAGE_STARTED", "ALERT_RECEIVED", "EVIDENCE_RETRIEVED", "CORRELATION_COMPLETED",
                "RISK_CALCULATED", "CLASSIFICATION_COMPLETED", "CASE_CREATED"}.issubset(actions)
    finally:
        session.close()


def test_escalated_case_status_is_escalated():
    from database.database import SessionLocal

    session = SessionLocal()
    try:
        _run("ALERT-1002", session=session)  # CRITICAL -> deve escalar
        session.commit()
        case = session.query(Case).filter_by(alert_id="ALERT-1002").one()
        assert case.status == "ESCALATED"
    finally:
        session.close()
