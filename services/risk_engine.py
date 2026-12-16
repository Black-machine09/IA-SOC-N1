"""
services/risk_engine.py — FASE 4

O risk score NUNCA é decidido pelo LLM (PROMPT original secção 8). Este
motor é 100% determinístico: cada ponto tem um RiskFactor com o motivo,
para que o score seja totalmente auditável numa entrevista.

Faixas (agents/schemas.Severity.from_score):
    0-29   LOW
    30-59  MEDIUM
    60-79  HIGH
    80-100 CRITICAL
"""

from __future__ import annotations

from agents.schemas import RiskFactor, RiskResult, Severity
from services.correlation import CorrelationResult
from services.enrichment import EnrichmentResult

ASSET_CRITICALITY_POINTS = {"critical": 25, "high": 15, "medium": 8, "low": 2}


def calculate_risk(
    alert: dict,
    correlation: CorrelationResult,
    enrichment: EnrichmentResult,
) -> RiskResult:
    factors: list[RiskFactor] = []
    score = 0.0

    # 1) Severidade original do alerta (peso 40%)
    base_pts = round(alert["severity"] * 0.4)
    if alert.get("wazuh_rule_level") is not None:
        base_reason = (
            f"Severidade da regra Wazuh: {alert['wazuh_rule_level']}/15 "
            f"(normalizada para {alert['severity']}/100)"
        )
    else:
        base_reason = f"Severidade original reportada pela fonte ({alert['source']}): {alert['severity']}/100"
    factors.append(RiskFactor(name="alert_base_severity", points=base_pts, reason=base_reason))
    score += base_pts

    # 2) Criticidade do ativo
    asset = enrichment.asset_context
    if asset:
        pts = ASSET_CRITICALITY_POINTS.get(asset.get("criticality"), 0)
        factors.append(RiskFactor(
            name="asset_criticality", points=pts,
            reason=f"Ativo {asset['hostname']} ({asset.get('type')}) com criticidade '{asset.get('criticality')}'",
        ))
        score += pts
    else:
        factors.append(RiskFactor(name="asset_criticality", points=0, reason="EVIDENCE_NOT_AVAILABLE — sem contexto de ativo"))

    # 3) Privilégio do utilizador (conta de serviço autorizada reduz o risco)
    user = enrichment.user_context
    if user:
        if user.get("is_privileged"):
            pts, reason = 20, f"Conta privilegiada envolvida: {user['username']} ({user.get('privilege')})"
        elif user.get("authorized_tool"):
            pts, reason = -20, f"Atividade associada a conta de serviço autorizada: {user['authorized_tool']}"
        else:
            pts, reason = 0, f"Conta padrão sem privilégios elevados: {user['username']}"
        factors.append(RiskFactor(name="user_privilege", points=pts, reason=reason))
        score += pts
    else:
        factors.append(RiskFactor(name="user_privilege", points=0, reason="EVIDENCE_NOT_AVAILABLE — sem contexto de utilizador"))

    # 4) Volume de eventos correlacionados
    vol_pts = min(correlation.event_count, 10)
    factors.append(RiskFactor(
        name="correlated_event_volume", points=vol_pts,
        reason=f"{correlation.event_count} evento(s) correlacionado(s) na janela analisada",
    ))
    score += vol_pts

    # 5) Autenticação bem-sucedida após falhas
    if correlation.successful_login_after_failures:
        factors.append(RiskFactor(
            name="success_after_failure_burst", points=20,
            reason="Login bem-sucedido detectado imediatamente após rajada de falhas de autenticação",
        ))
        score += 20

    # 6) Execução de processo sensível após login
    if correlation.sensitive_process_after_login:
        factors.append(RiskFactor(
            name="sensitive_process_execution", points=15,
            reason="Execução de PowerShell com comando codificado (-enc) após login bem-sucedido",
        ))
        score += 15

    # 7) Reputação de IP (origem/destino)
    for label, rep in (("source", enrichment.source_ip_reputation), ("destination", enrichment.destination_ip_reputation)):
        if not rep:
            continue
        if rep["reputation"] == "malicious":
            pts = 20
            factors.append(RiskFactor(
                name=f"{label}_ip_reputation", points=pts,
                reason=f"IP {rep['ip']} ({label}) com reputação maliciosa conhecida: {rep['category']}",
            ))
            score += pts
        elif rep["reputation"] == "trusted":
            pts = -15
            factors.append(RiskFactor(
                name=f"{label}_ip_reputation", points=pts,
                reason=f"IP {rep['ip']} ({label}) é infraestrutura interna confiável: {rep['category']}",
            ))
            score += pts

    # 8) Padrão de login anómalo (impossible travel)
    if alert["event_type"] == "impossible_travel":
        factors.append(RiskFactor(
            name="anomalous_login_pattern", points=15,
            reason="Padrão de login anómalo detectado pela fonte (impossible travel)",
        ))
        score += 15

    # 9) Scan amplo (múltiplos alvos distintos)
    if correlation.scan_target_count >= 5:
        factors.append(RiskFactor(
            name="broad_scan_pattern", points=10,
            reason=f"{correlation.scan_target_count} alvos distintos escaneados na janela correlacionada",
        ))
        score += 10

    final_score = max(0, min(100, round(score)))
    severity = Severity.from_score(final_score)
    return RiskResult(score=final_score, severity=severity, factors=factors)
