"""
tools/threat_intel.py — FASE 3

Ferramentas read-only de threat intelligence local (data/threat_intel.json).
Nunca consulta APIs externas (ver PROMPT original secção 7). Se não houver
registo local, devolve None — o chamador trata isso como
EVIDENCE_NOT_AVAILABLE em vez de inventar uma reputação.
"""

from __future__ import annotations

import json

from config import settings


def _load() -> dict:
    with open(settings.THREAT_INTEL_FILE, encoding="utf-8") as f:
        return json.load(f)


def check_ip_reputation(ip: str | None) -> dict | None:
    if not ip:
        return None
    for entry in _load().get("ip_reputation", []):
        if entry["ip"] == ip:
            return entry
    return None


def check_domain_reputation(domain: str | None) -> dict | None:
    if not domain:
        return None
    for entry in _load().get("domain_reputation", []):
        if entry.get("domain") == domain:
            return entry
    return None


def check_hash_reputation(file_hash: str | None) -> dict | None:
    if not file_hash:
        return None
    for entry in _load().get("hash_reputation", []):
        if entry.get("hash") == file_hash:
            return entry
    return None
