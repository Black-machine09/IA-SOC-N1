"""
tools/log_tools.py — FASE 3

Ferramenta read-only: procura eventos relacionados em data/logs.json para
uso do SOCTriageAgent (correlação, evidência).

A janela de correlação é um parâmetro explícito e o resultado alimenta
services/correlation.py.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta

from config import settings

DEFAULT_WINDOW = timedelta(minutes=30)


def _load_logs() -> list[dict]:
    with open(settings.LOGS_FILE, encoding="utf-8") as f:
        return json.load(f)


def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def search_related_logs(alert: dict, window: timedelta = DEFAULT_WINDOW) -> list[dict]:
    """Devolve eventos de data/logs.json relacionados com o alerta:
    mesmo alert_id, OU indicador partilhado (source_ip/username/hostname)
    dentro da janela temporal. Nunca inventa eventos — se nada corresponder,
    devolve lista vazia (o chamador deve tratar isso como EVIDENCE_NOT_AVAILABLE)."""
    alert_ts = _parse_ts(alert["timestamp"])
    seen: set[str] = set()
    related: list[dict] = []

    for event in _load_logs():
        if event["event_id"] in seen:
            continue

        same_alert = event.get("alert_id") == alert["alert_id"]
        shares_indicator = (
            (alert.get("source_ip") and event.get("source_ip") == alert["source_ip"])
            or (alert.get("username") and event.get("username") == alert["username"])
            or (alert.get("hostname") and event.get("hostname") == alert["hostname"])
        )

        if same_alert:
            related.append(event)
            seen.add(event["event_id"])
            continue

        if shares_indicator:
            event_ts = _parse_ts(event["timestamp"])
            if abs(event_ts - alert_ts) <= window:
                related.append(event)
                seen.add(event["event_id"])

    related.sort(key=lambda e: e["timestamp"])
    return related
