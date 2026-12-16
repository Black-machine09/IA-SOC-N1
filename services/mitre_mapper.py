"""
services/mitre_mapper.py — FASE 4

Mapeia o alerta + a cadeia correlacionada para técnicas MITRE ATT&CK,
usando SOMENTE a base local (tools/mitre.py) e evidência real presente nos
dados (event_type, raw_log, cadeia correlacionada). Nunca inventa uma
técnica sem evidência que a sustente.
"""

from __future__ import annotations

from agents.schemas import MitreTechnique
from services.correlation import CorrelationResult
from tools.mitre import get_mitre_technique


def _build(technique_id: str, evidence: list[str]) -> MitreTechnique | None:
    technique = get_mitre_technique(technique_id)
    if not technique:
        return None
    return MitreTechnique(
        technique_id=technique["technique_id"],
        name=technique["name"],
        tactic=technique["tactic"],
        evidence=evidence,
    )


def map_techniques(alert: dict, correlation: CorrelationResult) -> list[MitreTechnique]:
    techniques: list[MitreTechnique] = []

    # T1110 — Brute Force: falhas de autenticação presentes na cadeia
    if correlation.failed_auth_count > 0:
        evidence = [f"{correlation.failed_auth_count} authentication_failure event(s) in correlated chain"]
        t = _build("T1110", evidence)
        if t:
            techniques.append(t)
    elif alert.get("event_type") == "authentication_failure" and alert.get("raw_log"):
        evidence = [f"alert rule {alert.get('rule_id')}: {alert['raw_log']}"]
        t = _build("T1110", evidence)
        if t:
            techniques.append(t)

    # T1078 — Valid Accounts: login bem-sucedido após rajada de falhas,
    # ou uso anómalo de credenciais válidas (impossible travel)
    if correlation.successful_login_after_failures:
        t = _build("T1078", ["authentication_success event following authentication_failure burst for same username"])
        if t:
            techniques.append(t)
    elif alert["event_type"] == "impossible_travel":
        t = _build("T1078", [f"raw_log: {alert['raw_log']}"])
        if t:
            techniques.append(t)

    # T1059.001 — PowerShell: comando codificado após login
    raw_log_lower = alert.get("raw_log", "").lower()
    if correlation.sensitive_process_after_login or ("powershell" in raw_log_lower and "-enc" in raw_log_lower):
        t = _build("T1059.001", [f"raw_log: {alert['raw_log']}"])
        if t:
            techniques.append(t)

    # T1046 — Network Service Scanning
    if alert["event_type"] == "network_port_scan" or correlation.scan_target_count > 0:
        evidence = [f"rule: {alert['rule_name']}", f"scan_target_count={correlation.scan_target_count}"]
        t = _build("T1046", evidence)
        if t:
            techniques.append(t)

    return techniques
