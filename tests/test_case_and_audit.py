"""
tests/test_case_and_audit.py — FASE 9

Cobre services/case_manager.py (FASE 6) e services/audit.py (FASE 8).
"""

from __future__ import annotations

import pytest

from agents.schemas import Classification, Confidence, MitreTechnique, Severity, TriageResult
from database.database import SessionLocal
from services import case_manager
from services.audit import log_action, redact_secrets


def _sample_triage_result(escalate=False) -> TriageResult:
    return TriageResult(
        alert_id="ALERT-TEST",
        classification=Classification.TRUE_POSITIVE,
        severity=Severity.HIGH,
        risk_score=65,
        confidence=Confidence.HIGH,
        summary="test summary",
        evidence=["evt1"],
        correlated_events=["EVT-1"],
        mitre_attack=[MitreTechnique(technique_id="T1110", name="Brute Force", tactic="Credential Access", evidence=["x"])],
        recommended_actions=["do something"],
        escalate_to_n2=escalate,
        escalation_reason="test reason" if escalate else None,
        missing_information=[],
    )


class TestCaseManager:
    def test_create_case_new_status_when_not_escalated(self):
        session = SessionLocal()
        try:
            case = case_manager.create_case(session, _sample_triage_result(escalate=False))
            assert case.status == "NEW"
            assert case.case_id.startswith("CASE-")
        finally:
            session.close()

    def test_create_case_escalated_status_when_escalate_true(self):
        session = SessionLocal()
        try:
            case = case_manager.create_case(session, _sample_triage_result(escalate=True))
            assert case.status == "ESCALATED"
        finally:
            session.close()

    def test_valid_status_transition(self):
        session = SessionLocal()
        try:
            case = case_manager.create_case(session, _sample_triage_result(escalate=False))
            updated = case_manager.update_status(session, case.case_id, "TRIAGING")
            assert updated.status == "TRIAGING"
            updated = case_manager.update_status(session, case.case_id, "RESOLVED")
            assert updated.status == "RESOLVED"
        finally:
            session.close()

    def test_invalid_status_transition_raises(self):
        session = SessionLocal()
        try:
            case = case_manager.create_case(session, _sample_triage_result(escalate=False))
            with pytest.raises(case_manager.InvalidStatusTransition):
                case_manager.update_status(session, case.case_id, "CLOSED".replace("CLOSED", "RESOLVED"))
                # NEW -> RESOLVED direto não é permitido
            with pytest.raises(case_manager.InvalidStatusTransition):
                case_manager.update_status(session, case.case_id, "RESOLVED")
        finally:
            session.close()

    def test_update_unknown_case_raises_value_error(self):
        session = SessionLocal()
        try:
            with pytest.raises(ValueError):
                case_manager.update_status(session, "CASE-DOES-NOT-EXIST", "TRIAGING")
        finally:
            session.close()


class TestAuditLog:
    def test_log_action_persists_row(self):
        session = SessionLocal()
        try:
            entry = log_action(session, "ALERT_RECEIVED", alert_id="ALERT-1001", tool=None, result="OK")
            session.commit()
            assert entry.id is not None
            assert entry.action == "ALERT_RECEIVED"
        finally:
            session.close()

    def test_redact_secrets_strips_anthropic_key_pattern(self):
        text = "using key sk-ant-api03-abcdefghijklmnopqrstuvwxyz for the call"
        redacted = redact_secrets(text)
        assert "sk-ant-api03" not in redacted
        assert "[REDACTED]" in redacted

    def test_redact_secrets_leaves_normal_text_untouched(self):
        text = "8 failed authentication attempts for user jsantos"
        assert redact_secrets(text) == text

    def test_log_action_result_is_redacted_before_persisting(self):
        session = SessionLocal()
        try:
            entry = log_action(session, "TOOL_CALLED", result="leaked sk-ant-api03-shouldnotappearxxxx")
            session.commit()
            assert "sk-ant-api03" not in entry.result
        finally:
            session.close()
