"""
services/correlation.py — FASE 3

correlate_events(alert, events) analisa a cadeia de eventos relacionados
(já filtrados por tools/log_tools.search_related_logs) como uma sequência,
não como eventos independentes — exatamente o que o PROMPT original pede na
secção 12.

Tudo aqui é determinístico e derivado apenas dos campos presentes nos
eventos: nenhuma inferência é inventada, só contada/agrupada.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class CorrelationResult(BaseModel):
    event_count: int
    chain: list[dict]
    distinct_source_ips: list[str] = Field(default_factory=list)
    distinct_destination_hosts: list[str] = Field(default_factory=list)
    failed_auth_count: int = 0
    successful_login_after_failures: bool = False
    sensitive_process_after_login: bool = False
    scan_target_count: int = 0


def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def correlate_events(alert: dict, events: list[dict]) -> CorrelationResult:
    if not events:
        return CorrelationResult(event_count=0, chain=[])

    chain = sorted(events, key=lambda e: e["timestamp"])

    distinct_source_ips = sorted({e["source_ip"] for e in chain if e.get("source_ip")})
    distinct_destination_hosts = sorted(
        {e["hostname"] for e in chain if e.get("hostname")}
        | {e["destination_ip"] for e in chain if e.get("destination_ip")}
    )

    failed_auth_count = sum(1 for e in chain if e["event_type"] == "authentication_failure")

    # Sucesso de login depois de falhas: procura um evento de sucesso cujo
    # timestamp seja posterior a pelo menos um evento de falha para o mesmo
    # username/hostname.
    successful_login_after_failures = False
    for i, event in enumerate(chain):
        if event["event_type"] != "authentication_success":
            continue
        preceding = chain[:i]
        if any(
            p["event_type"] == "authentication_failure"
            and p.get("username") == event.get("username")
            for p in preceding
        ):
            successful_login_after_failures = True
            break

    # Execução de processo sensível (ex: PowerShell encoded) depois de um
    # login bem-sucedido na cadeia.
    sensitive_process_after_login = False
    had_success = False
    for event in chain:
        if event["event_type"] == "authentication_success":
            had_success = True
            continue
        if event["event_type"] == "process_creation" and had_success:
            detail = event.get("detail", "").lower()
            if "powershell" in detail and ("-enc" in detail or "encodedcommand" in detail):
                sensitive_process_after_login = True

    # Número de alvos distintos de scan (portas/hosts) — usado para
    # distinguir scan pontual de scan largo (cenário 6).
    scan_targets = {
        (e.get("destination_ip"), e.get("hostname"))
        for e in chain
        if e["event_type"] in ("network_connection", "network_port_scan")
    }

    return CorrelationResult(
        event_count=len(chain),
        chain=chain,
        distinct_source_ips=distinct_source_ips,
        distinct_destination_hosts=distinct_destination_hosts,
        failed_auth_count=failed_auth_count,
        successful_login_after_failures=successful_login_after_failures,
        sensitive_process_after_login=sensitive_process_after_login,
        scan_target_count=len(scan_targets),
    )
