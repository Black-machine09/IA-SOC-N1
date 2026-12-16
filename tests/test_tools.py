"""
tests/test_tools.py — FASE 9

Cobre tools/ (alert, log, user, asset, threat_intel, mitre) e
services/mitre_mapper.py. Cada ferramenta é read-only e devolve None /
lista vazia quando não há evidência — nunca inventa.
"""

from __future__ import annotations

from services.correlation import correlate_events
from services.mitre_mapper import map_techniques
from tools.alert_tools import get_alert, list_alert_ids
from tools.asset_tools import get_asset_context
from tools.log_tools import search_related_logs
from tools.mitre import get_mitre_technique, list_techniques
from tools.threat_intel import check_domain_reputation, check_hash_reputation, check_ip_reputation
from tools.user_tools import get_user_context


def test_get_alert_known_id():
    alert = get_alert("ALERT-1001")
    assert alert is not None
    assert alert["event_type"] == "authentication_failure_burst"


def test_get_alert_unknown_id_returns_none():
    assert get_alert("ALERT-DOES-NOT-EXIST") is None


def test_list_alert_ids_has_six_scenarios():
    assert len(list_alert_ids()) == 6


def test_search_related_logs_returns_evidence_for_known_alert():
    alert = get_alert("ALERT-1001")
    events = search_related_logs(alert)
    assert len(events) == 8


def test_get_user_context_known_and_unknown():
    assert get_user_context("administrator") is not None
    assert get_user_context("nonexistent_user") is None
    assert get_user_context(None) is None


def test_get_asset_context_known_and_unknown():
    assert get_asset_context("SRV-AD01") is not None
    assert get_asset_context("UNKNOWN-HOST") is None
    assert get_asset_context(None) is None


def test_check_ip_reputation_known_malicious():
    rep = check_ip_reputation("45.155.205.233")
    assert rep is not None
    assert rep["reputation"] == "malicious"


def test_check_ip_reputation_unknown_returns_none():
    assert check_ip_reputation("1.2.3.4") is None
    assert check_ip_reputation(None) is None


def test_check_domain_and_hash_reputation_empty_dataset_returns_none():
    """Não há dados de domínio/hash no laboratório ainda — o correto é
    devolver None (EVIDENCE_NOT_AVAILABLE), nunca inventar uma reputação."""
    assert check_domain_reputation("example.com") is None
    assert check_hash_reputation("deadbeef") is None


def test_get_mitre_technique_known_id():
    t = get_mitre_technique("T1110")
    assert t["name"] == "Brute Force"
    assert t["tactic"] == "Credential Access"


def test_get_mitre_technique_unknown_id_returns_none():
    assert get_mitre_technique("T9999") is None


def test_list_techniques_has_required_set():
    ids = {t["technique_id"] for t in list_techniques()}
    assert {"T1110", "T1059.001", "T1046", "T1078", "T1059"}.issubset(ids)


def test_mitre_mapping_brute_force():
    alert = get_alert("ALERT-1001")
    events = search_related_logs(alert)
    correlation = correlate_events(alert, events)
    techniques = map_techniques(alert, correlation)
    ids = {t.technique_id for t in techniques}
    assert "T1110" in ids
    # cada técnica mapeada tem evidência associada
    for t in techniques:
        assert len(t.evidence) > 0


def test_mitre_mapping_powershell():
    alert = get_alert("ALERT-1003")
    events = search_related_logs(alert)
    correlation = correlate_events(alert, events)
    techniques = map_techniques(alert, correlation)
    ids = {t.technique_id for t in techniques}
    assert "T1059.001" in ids


def test_mitre_mapping_port_scan():
    alert = get_alert("ALERT-1005")
    events = search_related_logs(alert)
    correlation = correlate_events(alert, events)
    techniques = map_techniques(alert, correlation)
    ids = {t.technique_id for t in techniques}
    assert "T1046" in ids


def test_mitre_mapping_never_invents_technique_without_evidence():
    """Um alerta sem nenhum indicador correlacionado não deve receber
    nenhuma técnica MITRE inventada."""
    fake_alert = {"event_type": "unknown_type", "raw_log": "nothing suspicious here"}
    from services.correlation import CorrelationResult
    empty_correlation = CorrelationResult(event_count=0, chain=[])
    techniques = map_techniques(fake_alert, empty_correlation)
    assert techniques == []
