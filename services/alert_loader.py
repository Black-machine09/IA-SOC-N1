"""
services/alert_loader.py

Camada de leitura de alertas simulados (data/alerts.json).
Não duplica dados — lê sempre diretamente do JSON do laboratório.
"""

from __future__ import annotations

import json

from config import settings
from database.database import get_session
from database.models import Alert as AlertModel


def load_alerts() -> list[dict]:
    """Devolve todos os alertas simulados, tal como estão em data/alerts.json."""
    with open(settings.ALERTS_FILE, encoding="utf-8") as f:
        return json.load(f)


def get_alert(alert_id: str) -> dict | None:
    """Devolve um alerta pelo alert_id, ou None se não existir."""
    for alert in load_alerts():
        if alert["alert_id"] == alert_id:
            return alert
    return None


def load_ingested_alerts(limit: int = 100) -> list[dict]:
    """Return safe normalized fields for the latest persisted Wazuh alerts."""
    with get_session() as session:
        rows = (
            session.query(AlertModel)
            .filter_by(source="Wazuh")
            .filter(AlertModel.raw_payload.is_not(None))
            .order_by(AlertModel.timestamp.desc(), AlertModel.id.desc())
            .limit(limit)
            .all()
        )
        return [_alert_summary(row) for row in rows]


def get_ingested_alert(alert_id: str) -> dict | None:
    """Return one Wazuh alert without its raw event payload or full log."""
    with get_session() as session:
        row = (
            session.query(AlertModel)
            .filter_by(alert_id=alert_id, source="Wazuh")
            .filter(AlertModel.raw_payload.is_not(None))
            .one_or_none()
        )
        return _alert_summary(row) if row is not None else None


def _alert_summary(row: AlertModel) -> dict:
    return {
        "alert_id": row.alert_id,
        "timestamp": row.timestamp,
        "source": row.source,
        "rule_id": row.rule_id,
        "rule_name": row.rule_name,
        "severity": row.severity,
        "source_ip": row.source_ip,
        "destination_ip": row.destination_ip,
        "username": row.username,
        "hostname": row.hostname,
        "event_type": row.event_type,
    }
