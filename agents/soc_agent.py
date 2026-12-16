"""
agents/soc_agent.py — FASE 5

SOCTriageAgent: orquestra o pipeline completo (PROMPT original secção 5).

    Alert -> Validation -> Evidence -> Correlation -> Enrichment -> MITRE
    -> Risk Engine -> Classification -> AI Analysis (LLM) -> TriageResult
    -> Escalation decision -> (opcional) Case creation + Audit log

O LLM só entra depois de risk_score, classification e mitre_attack já
estarem decididos deterministicamente — a sua função é só narrar.

O agente NUNCA executa ações destrutivas (PROMPT secção 17): só produz uma
recomendação (`escalate_to_n2`) para um analista humano aprovar.
"""

from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from agents.prompts import build_analysis_prompt
from agents.schemas import Classification, Severity, TriageResult
from config import settings
from providers.llm import LLMProvider
from providers.mock import MockLLMProvider
from providers.siem import SIEMProvider, WazuhConnectionError, wazuh_timestamp_is_missing
from services import case_manager
from services.audit import log_action
from services.classification import classify
from services.correlation import correlate_events
from services.enrichment import enrich_indicators
from services.ingestion import ingest_alert
from services.mitre_mapper import map_techniques
from services.risk_engine import calculate_risk
from database.models import Alert as AlertModel
from tools.alert_tools import get_alert
from tools.log_tools import search_related_logs


class AlertNotFoundError(Exception):
    pass


logger = logging.getLogger(__name__)


def get_llm_provider() -> LLMProvider:
    """Fábrica do provider de LLM. Cai para MockLLMProvider sempre que
    LLM_PROVIDER=anthropic mas não houver API key, ou se a inicialização do
    AnthropicProvider falhar por qualquer motivo — o laboratório continua
    funcional offline (PROMPT original secção 6/MOCK FIRST)."""
    if settings.LLM_PROVIDER == "anthropic":
        if not settings.ANTHROPIC_API_KEY:
            logger.warning("LLM_PROVIDER=anthropic without ANTHROPIC_API_KEY; using mock provider")
            return MockLLMProvider()
        try:
            from providers.anthropic import AnthropicProvider

            return AnthropicProvider()
        except Exception as exc:  # noqa: BLE001 — fallback explícito quando o provider não inicializa
            logger.warning("Anthropic provider unavailable (%s); using mock provider", type(exc).__name__)
            return MockLLMProvider()
    return MockLLMProvider()


_ESCALATE_MATRIX = {
    (Classification.TRUE_POSITIVE, Severity.CRITICAL): "TRUE_POSITIVE com severidade CRITICAL requer investigação N2 imediata",
    (Classification.TRUE_POSITIVE, Severity.HIGH): "TRUE_POSITIVE com severidade HIGH requer investigação N2",
    (Classification.SUSPICIOUS, Severity.CRITICAL): "Atividade SUSPICIOUS com risk score CRITICAL justifica revisão N2",
}


def _decide_escalation(classification: Classification, severity: Severity) -> tuple[bool, str | None]:
    reason = _ESCALATE_MATRIX.get((classification, severity))
    return (reason is not None, reason)


class SOCTriageAgent:
    def __init__(self, llm_provider: LLMProvider | None = None, siem_provider: SIEMProvider | None = None) -> None:
        self.llm_provider = llm_provider or get_llm_provider()
        # None mantém o comportamento original (tools.alert_tools sobre data/alerts.json).
        # Passar um SIEMProvider real (ex: WazuhProvider()) liga o pipeline a alertas
        # vindos de fora do laboratório, sem mudar mais nenhuma linha do agente.
        self.siem_provider = siem_provider

    def _fetch_alert(self, alert_id: str, session: Session | None = None) -> dict | None:
        if self.siem_provider is None:
            if session is not None:
                stored = (
                    session.query(AlertModel)
                    .filter_by(alert_id=alert_id, source="Wazuh")
                    .filter(AlertModel.raw_payload.is_not(None))
                    .one_or_none()
                )
                if stored is not None:
                    return {
                        "alert_id": stored.alert_id,
                        "timestamp": stored.timestamp,
                        "source": stored.source,
                        "rule_id": stored.rule_id,
                        "rule_name": stored.rule_name,
                        "severity": stored.severity,
                        "source_ip": stored.source_ip,
                        "destination_ip": stored.destination_ip,
                        "username": stored.username,
                        "hostname": stored.hostname,
                        "event_type": stored.event_type,
                        "raw_log": stored.raw_log,
                        "wazuh_rule_level": stored.wazuh_rule_level,
                        "raw_payload": stored.raw_payload,
                    }
            return get_alert(alert_id)
        for alert in self.siem_provider.fetch_alerts(size=1000):
            if alert.get("alert_id") == alert_id:
                if session is not None:
                    ingest_alert(session, alert)
                return alert
        return None

    def _fetch_related_events(self, alert: dict, session: Session | None) -> list[dict]:
        """Usa fetch_related_events() do siem_provider quando disponível
        (ex: WazuhProvider, consulta real ao Indexer). Caso contrário — sem
        provider, ou provider sem esse método (ex: MockSIEMProvider) —
        mantém o comportamento original sobre data/logs.json. Uma falha de
        rede no Wazuh nunca aborta a triagem: cai para lista vazia
        (EVIDENCE_NOT_AVAILABLE), nunca inventa evidência."""
        if self.siem_provider is not None and hasattr(self.siem_provider, "fetch_related_events"):
            try:
                return self.siem_provider.fetch_related_events(alert)
            except WazuhConnectionError as exc:
                logger.warning("Wazuh related-event lookup failed (%s)", type(exc).__name__)
                if session:
                    log_action(session, "TOOL_CALLED", alert_id=alert.get("alert_id"),
                                tool="WazuhProvider.fetch_related_events", result="FAILED")
                return []
        if alert.get("source") == "Wazuh" and alert.get("raw_payload") is not None:
            return []
        return search_related_logs(alert)

    def run_triage(self, alert_id: str, session: Session | None = None) -> TriageResult:
        # 1. Validate alert
        if session:
            log_action(session, "TRIAGE_STARTED", alert_id=alert_id)
        alert = self._fetch_alert(alert_id, session)
        if alert is None:
            if session:
                log_action(session, "ALERT_RECEIVED", alert_id=alert_id, result="NOT_FOUND")
            raise AlertNotFoundError(f"Alert '{alert_id}' not found in data/alerts.json")
        if session:
            log_action(session, "ALERT_RECEIVED", alert_id=alert_id, result="OK")

        # 2. Gather evidence
        events = self._fetch_related_events(alert, session)
        if session:
            log_action(session, "EVIDENCE_RETRIEVED", alert_id=alert_id,
                        tool="log_tools.search_related_logs" if self.siem_provider is None else "WazuhProvider.fetch_related_events",
                        result=f"{len(events)} related event(s)")

        # 3. Correlate events
        correlation = correlate_events(alert, events)
        if session:
            log_action(session, "CORRELATION_COMPLETED", alert_id=alert_id, tool="services.correlation",
                        result=f"event_count={correlation.event_count}")

        # 4. Enrich (user/asset/threat intel)
        enrichment = enrich_indicators(alert)
        if session:
            log_action(session, "TOOL_CALLED", alert_id=alert_id, tool="services.enrichment",
                        result="user/asset/threat_intel lookup completed")

        # 5. MITRE ATT&CK mapping
        mitre = map_techniques(alert, correlation)

        # 6. Risk engine (determinístico)
        risk = calculate_risk(alert, correlation, enrichment)
        if session:
            log_action(session, "RISK_CALCULATED", alert_id=alert_id, tool="services.risk_engine",
                        result=f"score={risk.score} severity={risk.severity.value}")

        # 7. Classification (determinística)
        classification, confidence, missing = classify(alert, risk, correlation, enrichment)
        if session:
            log_action(session, "CLASSIFICATION_COMPLETED", alert_id=alert_id, tool="services.classification",
                        result=f"{classification.value} (confidence={confidence.value})")

        # 8. AI analysis — só narra, não decide números
        context = {
            "alert": _llm_alert_context(alert),
            "correlation": _llm_correlation_context(correlation.model_dump(mode="json")),
            "enrichment": enrichment.model_dump(mode="json"),
            "risk": risk.model_dump(mode="json"),
            "classification": classification.value,
            "mitre_attack": [t.model_dump(mode="json") for t in mitre],
            "missing_information": missing,
        }
        try:
            ai_result = self.llm_provider.analyze(build_analysis_prompt(), context)
        except Exception as exc:  # noqa: BLE001 — fallback explícito para indisponibilidade do LLM
            logger.warning("LLM analysis failed (%s); using mock provider", type(exc).__name__)
            ai_result = MockLLMProvider().analyze(build_analysis_prompt(), context)

        # 9. Escalation decision (humano decide de facto — isto é só recomendação)
        escalate, escalation_reason = _decide_escalation(classification, risk.severity)

        evidence_lines = [f"{e['timestamp']} — {e['event_type']} — {e.get('detail', '')}" for e in correlation.chain]

        result = TriageResult(
            alert_id=alert["alert_id"],
            classification=classification,
            severity=risk.severity,
            risk_score=risk.score,
            confidence=confidence,
            summary=ai_result.get("summary", ""),
            evidence=evidence_lines,
            correlated_events=[e["event_id"] for e in correlation.chain],
            mitre_attack=mitre,
            recommended_actions=ai_result.get("recommended_actions", []),
            escalate_to_n2=escalate,
            escalation_reason=escalation_reason,
            missing_information=missing,
        )

        # 10. Case creation (opcional — só se houver sessão de BD)
        if session:
            case = case_manager.create_case(session, result)
            log_action(session, "CASE_CREATED", alert_id=alert_id, tool="services.case_manager",
                        result=f"{case.case_id} status={case.status}")
            if escalate:
                log_action(session, "ESCALATION_REQUESTED", alert_id=alert_id,
                            result=escalation_reason or "")

        return result


def _llm_alert_context(alert: dict) -> dict:
    """Pass only bounded, normalized alert fields to the model, never its raw JSON envelope."""
    allowed = (
        "alert_id",
        "timestamp",
        "source",
        "rule_id",
        "rule_name",
        "severity",
        "wazuh_rule_level",
        "source_ip",
        "destination_ip",
        "username",
        "hostname",
        "event_type",
        "raw_log",
    )
    context: dict = {}
    for key in allowed:
        value = alert.get(key)
        if value is None:
            continue
        context[key] = value[:4000] if key == "raw_log" and isinstance(value, str) else value
    payload = alert.get("raw_payload")
    if alert.get("source") == "Wazuh" and isinstance(payload, dict):
        context["source_timestamp_missing"] = wazuh_timestamp_is_missing(payload)
    return context


def _llm_correlation_context(correlation: dict) -> dict:
    events = []
    for event in correlation.get("chain", [])[:50]:
        events.append(
            {
                key: str(event.get(key, ""))[:1000]
                for key in (
                    "event_id",
                    "timestamp",
                    "source_ip",
                    "destination_ip",
                    "username",
                    "hostname",
                    "event_type",
                    "detail",
                )
                if event.get(key) is not None
            }
        )
    return {
        key: correlation.get(key)
        for key in (
            "event_count",
            "distinct_source_ips",
            "distinct_destination_hosts",
            "failed_auth_count",
            "successful_login_after_failures",
            "sensitive_process_after_login",
            "scan_target_count",
        )
    } | {"chain": events}
