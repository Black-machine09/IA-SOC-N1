"""
tests/test_correlation.py — FASE 9

Cobre services/correlation.py: correlate_events() deve tratar a sequência
de eventos como uma cadeia, não como eventos independentes.
"""

from __future__ import annotations

from services.correlation import correlate_events
from tools.alert_tools import get_alert
from tools.log_tools import search_related_logs


def test_event_correlation_brute_force_chain():
    alert = get_alert("ALERT-1001")
    events = search_related_logs(alert)
    result = correlate_events(alert, events)

    assert result.event_count == 8
    assert result.failed_auth_count == 8
    assert result.successful_login_after_failures is False
    assert "45.155.205.233" in result.distinct_source_ips


def test_event_correlation_success_after_failures():
    alert = get_alert("ALERT-1002")
    events = search_related_logs(alert)
    result = correlate_events(alert, events)

    assert result.successful_login_after_failures is True
    assert result.failed_auth_count >= 3


def test_event_correlation_sensitive_process_after_login():
    alert = get_alert("ALERT-1003")
    events = search_related_logs(alert)
    result = correlate_events(alert, events)

    assert result.sensitive_process_after_login is True


def test_event_correlation_no_events_returns_empty_result():
    fake_alert = {
        "alert_id": "ALERT-DOES-NOT-EXIST",
        "timestamp": "2026-01-01T00:00:00Z",
        "source_ip": None,
        "username": None,
        "hostname": None,
    }
    result = correlate_events(fake_alert, [])
    assert result.event_count == 0
    assert result.chain == []


def test_correlation_chain_is_time_ordered():
    alert = get_alert("ALERT-1001")
    events = search_related_logs(alert)
    result = correlate_events(alert, events)
    timestamps = [e["timestamp"] for e in result.chain]
    assert timestamps == sorted(timestamps)


def test_false_positive_scan_has_multiple_destinations():
    """Cenário 6: o scan do svc_scanner atinge vários hosts — a correlação
    deve capturar essa amplitude via indicador partilhado (username), não
    só via alert_id."""
    alert = get_alert("ALERT-1006")
    events = search_related_logs(alert)
    result = correlate_events(alert, events)
    assert len(result.distinct_destination_hosts) >= 2
