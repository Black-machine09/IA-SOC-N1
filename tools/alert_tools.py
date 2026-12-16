"""
tools/alert_tools.py — FASE 3

Ferramenta read-only usada pelo SOCTriageAgent para obter o alerta.
Reutiliza a camada de leitura já validada na Fase 1 (services/alert_loader),
sem duplicar a lógica de parsing de JSON.
"""

from __future__ import annotations

from services.alert_loader import get_alert as _get_alert
from services.alert_loader import load_alerts as _load_alerts


def get_alert(alert_id: str) -> dict | None:
    """Devolve o alerta bruto (dict) pelo alert_id, ou None se não existir."""
    return _get_alert(alert_id)


def list_alert_ids() -> list[str]:
    return [a["alert_id"] for a in _load_alerts()]
