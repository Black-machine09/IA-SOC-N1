"""
services/enrichment.py — FASE 3

Agrega o contexto disponível para um alerta (reputação de IP, utilizador,
ativo) numa única estrutura, para consumo pelo risk engine e pelo agente.
Não decide nada — só agrega o que as ferramentas devolveram.
"""

from __future__ import annotations

from pydantic import BaseModel

from tools.asset_tools import get_asset_context
from tools.threat_intel import check_ip_reputation
from tools.user_tools import get_user_context


class EnrichmentResult(BaseModel):
    user_context: dict | None = None
    asset_context: dict | None = None
    source_ip_reputation: dict | None = None
    destination_ip_reputation: dict | None = None


def enrich_indicators(alert: dict) -> EnrichmentResult:
    return EnrichmentResult(
        user_context=get_user_context(alert.get("username")),
        asset_context=get_asset_context(alert.get("hostname")),
        source_ip_reputation=check_ip_reputation(alert.get("source_ip")),
        destination_ip_reputation=check_ip_reputation(alert.get("destination_ip")),
    )
