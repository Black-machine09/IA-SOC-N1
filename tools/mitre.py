"""
tools/mitre.py — FASE 3/4

Ferramenta read-only: base local de técnicas MITRE ATT&CK (data/mitre.json).
"""

from __future__ import annotations

import json

from config import settings


def _load() -> list[dict]:
    with open(settings.MITRE_FILE, encoding="utf-8") as f:
        return json.load(f)


def get_mitre_technique(technique_id: str) -> dict | None:
    """Devolve {technique_id, name, tactic} para um ID conhecido, ou None."""
    for t in _load():
        if t["technique_id"] == technique_id:
            return t
    return None


def list_techniques() -> list[dict]:
    return _load()
