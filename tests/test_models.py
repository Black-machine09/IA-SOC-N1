"""
tests/test_models.py — Fase 1

Cobre:
- validação dos schemas Pydantic (SecurityAlert, RiskResult, TriageResult, SecurityCase)
- persistência básica em SQLite via SQLAlchemy (Alert, Case, AuditLog)
- integridade dos dados simulados em data/*.json (os 6 cenários existem e são consistentes)
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from agents.schemas import (
    Classification,
    Confidence,
    EvidenceStatus,
    MitreTechnique,
    RiskFactor,
    RiskResult,
    SecurityAlert,
    SecurityCase,
    Severity,
    TriageResult,
)
from config import settings
from database.database import SessionLocal, engine, get_session, init_db
from database.models import AuditLog, Base, Case, Alert as AlertModel


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _fresh_db():
    """Recria as tabelas antes de cada teste para isolar o estado."""
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture
def sample_alert_data() -> dict:
    return {
        "alert_id": "ALERT-9999",
        "timestamp": datetime.now(timezone.utc),
        "source": "Wazuh",
        "rule_id": "5720",
        "rule_name": "Multiple failed logins",
        "severity": 65,
        "source_ip": "45.155.205.233",
        "destination_ip": "10.10.5.42",
        "username": "jsantos",
        "hostname": "WKS-FIN-042",
        "event_type": "authentication_failure_burst",
        "raw_log": "8 failed logins in 180s",
    }


# ---------------------------------------------------------------------------
# Pydantic schemas
# ---------------------------------------------------------------------------

class TestSecurityAlertSchema:
    def test_valid_alert_parses(self, sample_alert_data):
        alert = SecurityAlert(**sample_alert_data)
        assert alert.alert_id == "ALERT-9999"
        assert alert.severity == 65

    def test_missing_required_field_raises(self, sample_alert_data):
        del sample_alert_data["rule_id"]
        with pytest.raises(ValidationError):
            SecurityAlert(**sample_alert_data)

    def test_blank_alert_id_rejected(self, sample_alert_data):
        sample_alert_data["alert_id"] = "   "
        with pytest.raises(ValidationError):
            SecurityAlert(**sample_alert_data)

    def test_optional_fields_can_be_none(self, sample_alert_data):
        sample_alert_data["source_ip"] = None
        sample_alert_data["username"] = None
        alert = SecurityAlert(**sample_alert_data)
        assert alert.source_ip is None
        assert alert.username is None

    def test_severity_out_of_range_rejected(self, sample_alert_data):
        sample_alert_data["severity"] = 150
        with pytest.raises(ValidationError):
            SecurityAlert(**sample_alert_data)


class TestSeverityMapping:
    @pytest.mark.parametrize(
        "score,expected",
        [
            (0, Severity.LOW),
            (29, Severity.LOW),
            (30, Severity.MEDIUM),
            (59, Severity.MEDIUM),
            (60, Severity.HIGH),
            (79, Severity.HIGH),
            (80, Severity.CRITICAL),
            (100, Severity.CRITICAL),
        ],
    )
    def test_from_score_boundaries(self, score, expected):
        assert Severity.from_score(score) == expected

    def test_from_score_out_of_bounds_raises(self):
        with pytest.raises(ValueError):
            Severity.from_score(101)
        with pytest.raises(ValueError):
            Severity.from_score(-1)


class TestRiskAndTriageSchemas:
    def test_risk_result_valid(self):
        risk = RiskResult(
            score=82,
            severity=Severity.CRITICAL,
            factors=[RiskFactor(name="asset_criticality", points=20, reason="SRV-AD01 is critical")],
        )
        assert risk.score == 82
        assert len(risk.factors) == 1

    def test_triage_result_requires_valid_classification_enum(self):
        with pytest.raises(ValidationError):
            TriageResult(
                alert_id="ALERT-1001",
                classification="NOT_A_REAL_CLASSIFICATION",
                severity=Severity.HIGH,
                risk_score=65,
                confidence=Confidence.MEDIUM,
                summary="test",
                escalate_to_n2=True,
            )

    def test_triage_result_valid_minimal(self):
        result = TriageResult(
            alert_id="ALERT-1001",
            classification=Classification.TRUE_POSITIVE,
            severity=Severity.HIGH,
            risk_score=65,
            confidence=Confidence.MEDIUM,
            summary="Brute force detected against jsantos from known-malicious IP.",
            escalate_to_n2=True,
            escalation_reason="Privileged asset targeted",
        )
        assert result.escalate_to_n2 is True
        assert result.mitre_attack == []

    def test_security_case_from_triage_result(self):
        case = SecurityCase(
            case_id="CASE-0001",
            alert_id="ALERT-1001",
            created_at=datetime.now(timezone.utc),
            classification=Classification.TRUE_POSITIVE,
            severity=Severity.HIGH,
        )
        assert case.status.value == "NEW"


class TestMitreTechnique:
    def test_mitre_technique_valid(self):
        t = MitreTechnique(technique_id="T1110", name="Brute Force", tactic="Credential Access")
        assert t.evidence == []


# ---------------------------------------------------------------------------
# Database layer
# ---------------------------------------------------------------------------

class TestDatabasePersistence:
    def test_init_db_creates_tables(self):
        init_db()
        from sqlalchemy import inspect

        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        assert {"alerts", "cases", "audit_logs"}.issubset(tables)

    def test_insert_and_query_alert(self, sample_alert_data):
        with get_session() as session:
            row = AlertModel(**sample_alert_data)
            session.add(row)

        with get_session() as session:
            fetched = session.query(AlertModel).filter_by(alert_id="ALERT-9999").one()
            assert fetched.username == "jsantos"
            assert fetched.severity == 65

    def test_duplicate_alert_id_rejected(self, sample_alert_data):
        with pytest.raises(Exception):
            with get_session() as session:
                session.add(AlertModel(**sample_alert_data))
                session.add(AlertModel(**sample_alert_data))

    def test_insert_case_linked_to_alert(self, sample_alert_data):
        with get_session() as session:
            session.add(AlertModel(**sample_alert_data))

        with get_session() as session:
            case = Case(
                case_id="CASE-0001",
                alert_id="ALERT-9999",
                classification="TRUE_POSITIVE",
                severity="HIGH",
                status="NEW",
                risk_score=65,
                confidence="MEDIUM",
            )
            session.add(case)

        with get_session() as session:
            fetched = session.query(Case).filter_by(case_id="CASE-0001").one()
            assert fetched.alert.username == "jsantos"

    def test_audit_log_insert(self):
        with get_session() as session:
            session.add(AuditLog(alert_id="ALERT-9999", action="ALERT_RECEIVED", tool=None, result="ok"))

        with get_session() as session:
            logs = session.query(AuditLog).all()
            assert len(logs) == 1
            assert logs[0].action == "ALERT_RECEIVED"


# ---------------------------------------------------------------------------
# Data integrity (data/*.json)
# ---------------------------------------------------------------------------

class TestSimulatedData:
    def _load(self, path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    def test_alerts_file_has_six_scenarios(self):
        alerts = self._load(settings.ALERTS_FILE)
        assert len(alerts) == 6

    def test_every_alert_parses_as_security_alert(self):
        alerts = self._load(settings.ALERTS_FILE)
        for raw in alerts:
            SecurityAlert(**raw)  # não deve levantar ValidationError

    def test_alert_ids_are_unique(self):
        alerts = self._load(settings.ALERTS_FILE)
        ids = [a["alert_id"] for a in alerts]
        assert len(ids) == len(set(ids))

    def test_logs_reference_existing_alert_ids(self):
        alerts = {a["alert_id"] for a in self._load(settings.ALERTS_FILE)}
        logs = self._load(settings.LOGS_FILE)
        for event in logs:
            assert event["alert_id"] in alerts

    def test_mitre_base_has_required_techniques(self):
        mitre = self._load(settings.MITRE_FILE)
        ids = {t["technique_id"] for t in mitre}
        required = {"T1110", "T1059.001", "T1046", "T1078", "T1059"}
        assert required.issubset(ids)

    def test_false_positive_scenario_user_is_authorized(self):
        """Cenário 6 (PROMPT secção 11): confirma que o utilizador do scan
        interno está marcado como autorizado nos dados de users.json —
        é essa evidência real que o agente deve usar para classificar FALSE_POSITIVE."""
        users = self._load(settings.USERS_FILE)
        scanner = next(u for u in users if u["username"] == "svc_scanner")
        assert scanner["privilege"] == "service_account"
        assert "authorized_tool" in scanner

    def test_threat_intel_flags_malicious_ips_used_in_scenarios(self):
        intel = self._load(settings.THREAT_INTEL_FILE)
        malicious_ips = {e["ip"] for e in intel["ip_reputation"] if e["reputation"] == "malicious"}
        alerts = self._load(settings.ALERTS_FILE)
        brute_force_ips = {a["source_ip"] for a in alerts if a["event_type"].startswith("authentication_")}
        assert brute_force_ips & malicious_ips
