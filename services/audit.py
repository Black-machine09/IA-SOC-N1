"""
services/audit.py — FASE 8

Registo de auditoria (PROMPT original secção 18). Toda ação relevante do
pipeline é gravada em AuditLog. NUNCA regista API keys ou outros segredos —
redact_secrets() filtra padrões comuns antes de persistir, como defesa
adicional (o chamador também não deve passar segredos aqui).
"""

from __future__ import annotations

import re

from sqlalchemy.orm import Session

from database.models import AuditLog

# Padrões defensivos: chaves de API costumam ter prefixos reconhecíveis
# (ex: sk-ant-..., sk-...) ou serem strings longas alfanuméricas.
_SECRET_PATTERNS = [
    re.compile(r"sk-ant-[a-zA-Z0-9\-_]{10,}"),
    re.compile(r"sk-[a-zA-Z0-9]{20,}"),
]


def redact_secrets(text: str) -> str:
    if not text:
        return text
    redacted = text
    for pattern in _SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED]", redacted)
    return redacted


def log_action(
    session: Session,
    action: str,
    alert_id: str | None = None,
    tool: str | None = None,
    result: str = "",
) -> AuditLog:
    """Grava uma linha de auditoria. `result` passa sempre por redact_secrets()."""
    entry = AuditLog(
        alert_id=alert_id,
        action=action,
        tool=tool,
        result=redact_secrets(result),
    )
    session.add(entry)
    session.flush()
    return entry
