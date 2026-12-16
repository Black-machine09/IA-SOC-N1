"""
services/classification.py — FASE 4/5

Classificação determinística do alerta. O LLM (FASE 5) narra o resultado,
mas NÃO decide a classificação — decide-se aqui, a partir do risk_score
(também determinístico) e da evidência correlacionada real.

Classificações possíveis (agents/schemas.Classification):
    TRUE_POSITIVE / FALSE_POSITIVE / SUSPICIOUS / INSUFFICIENT_DATA
"""

from __future__ import annotations

from agents.schemas import Classification, Confidence, RiskResult
from services.correlation import CorrelationResult
from services.enrichment import EnrichmentResult


def _missing_information(alert: dict, enrichment: EnrichmentResult, correlation: CorrelationResult) -> list[str]:
    missing: list[str] = []
    if enrichment.user_context is None and alert.get("username"):
        missing.append(f"user_context for '{alert['username']}': EVIDENCE_NOT_AVAILABLE")
    if enrichment.asset_context is None and alert.get("hostname"):
        missing.append(f"asset_context for '{alert['hostname']}': EVIDENCE_NOT_AVAILABLE")
    if enrichment.source_ip_reputation is None and alert.get("source_ip"):
        missing.append(f"threat_intel for source_ip '{alert['source_ip']}': EVIDENCE_NOT_AVAILABLE")
    if correlation.event_count == 0:
        missing.append("correlated_events: INSUFFICIENT_DATA")
    return missing


def _has_authorization_evidence(correlation: CorrelationResult) -> bool:
    """Procura, na cadeia correlacionada REAL, uma referência explícita a
    atividade autorizada (ex: EVT-24 em data/logs.json menciona um change
    request). Nunca assume autorização sem essa evidência textual."""
    for event in correlation.chain:
        detail = event.get("detail", "").lower()
        if "authoriz" in detail:
            return True
    return False


def classify(
    alert: dict,
    risk: RiskResult,
    correlation: CorrelationResult,
    enrichment: EnrichmentResult,
) -> tuple[Classification, Confidence, list[str]]:
    missing = _missing_information(alert, enrichment, correlation)

    # Sem evidência correlacionada e sem nenhum contexto -> não dá para concluir
    alert_is_evidence = (
        alert.get("source") == "Wazuh"
        and alert.get("raw_payload") is not None
        and alert.get("rule_id") not in (None, "", "unknown")
        and bool(alert.get("raw_log"))
    )
    if (
        correlation.event_count == 0
        and enrichment.user_context is None
        and enrichment.asset_context is None
        and not alert_is_evidence
    ):
        return Classification.INSUFFICIENT_DATA, Confidence.LOW, missing

    # Atividade explicada por conta de serviço autorizada + evidência textual de autorização
    user = enrichment.user_context
    if user and user.get("authorized_tool") and _has_authorization_evidence(correlation):
        return Classification.FALSE_POSITIVE, Confidence.HIGH, missing

    malicious_ip = (
        (enrichment.source_ip_reputation or {}).get("reputation") == "malicious"
        or (enrichment.destination_ip_reputation or {}).get("reputation") == "malicious"
    )
    strong_signal = malicious_ip or correlation.successful_login_after_failures or correlation.sensitive_process_after_login

    if risk.score >= 60 and strong_signal:
        confidence = Confidence.HIGH if len(missing) == 0 else Confidence.MEDIUM
        return Classification.TRUE_POSITIVE, confidence, missing

    if risk.score >= 30:
        confidence = Confidence.MEDIUM if len(missing) <= 1 else Confidence.LOW
        return Classification.SUSPICIOUS, confidence, missing

    if correlation.event_count > 0:
        return Classification.SUSPICIOUS, Confidence.LOW, missing

    return Classification.INSUFFICIENT_DATA, Confidence.LOW, missing
