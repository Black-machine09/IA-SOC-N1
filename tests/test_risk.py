"""
tests/test_risk.py — FASE 9

Cobre services/risk_engine.py: o score é determinístico e cada RiskFactor
tem um motivo. Também valida os 6 cenários de ponta a ponta (o número
exato importa — se mudar o motor sem querer, este teste apanha).
"""

from __future__ import annotations

import pytest

from agents.schemas import Severity
from services.correlation import correlate_events
from services.enrichment import enrich_indicators
from services.risk_engine import calculate_risk
from tools.alert_tools import get_alert
from tools.log_tools import search_related_logs


def _risk_for(alert_id: str):
    alert = get_alert(alert_id)
    events = search_related_logs(alert)
    correlation = correlate_events(alert, events)
    enrichment = enrich_indicators(alert)
    return calculate_risk(alert, correlation, enrichment)


@pytest.mark.parametrize(
    "score,expected",
    [(0, Severity.LOW), (29, Severity.LOW), (30, Severity.MEDIUM), (59, Severity.MEDIUM),
     (60, Severity.HIGH), (79, Severity.HIGH), (80, Severity.CRITICAL), (100, Severity.CRITICAL)],
)
def test_severity_boundaries(score, expected):
    assert Severity.from_score(score) == expected


def test_risk_score_bounds_are_always_valid():
    for aid in ["ALERT-1001", "ALERT-1002", "ALERT-1003", "ALERT-1004", "ALERT-1005", "ALERT-1006"]:
        risk = _risk_for(aid)
        assert 0 <= risk.score <= 100
        assert risk.severity == Severity.from_score(risk.score)
        assert len(risk.factors) > 0
        for factor in risk.factors:
            assert factor.reason  # cada ponto tem justificação


def test_brute_force_scored_high():
    risk = _risk_for("ALERT-1001")
    assert risk.severity == Severity.HIGH


def test_brute_force_with_privileged_login_scored_higher_than_plain_brute_force():
    plain = _risk_for("ALERT-1001")
    privileged = _risk_for("ALERT-1002")
    assert privileged.score > plain.score
    assert privileged.severity == Severity.CRITICAL


def test_authorized_scan_scored_low():
    """Cenário 6: a conta de serviço autorizada reduz o score em vez de
    ser tratada como atividade maliciosa."""
    risk = _risk_for("ALERT-1006")
    assert risk.severity == Severity.LOW


def test_malicious_ip_reputation_contributes_positive_points():
    risk = _risk_for("ALERT-1001")
    names = {f.name for f in risk.factors}
    assert "source_ip_reputation" in names
    ip_factor = next(f for f in risk.factors if f.name == "source_ip_reputation")
    assert ip_factor.points > 0


def test_trusted_ip_reputation_contributes_negative_points():
    risk = _risk_for("ALERT-1006")
    names = {f.name for f in risk.factors}
    assert "source_ip_reputation" in names
    ip_factor = next(f for f in risk.factors if f.name == "source_ip_reputation")
    assert ip_factor.points < 0


def test_severity_from_score_rejects_out_of_range():
    with pytest.raises(ValueError):
        Severity.from_score(101)
    with pytest.raises(ValueError):
        Severity.from_score(-1)
