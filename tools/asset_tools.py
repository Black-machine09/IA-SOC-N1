"""
tools/asset_tools.py — FASE 3

Ferramenta read-only: contexto de ativo (data/assets.json).
"""

from __future__ import annotations

from services.asset_context import get_asset_context as _get_asset_context


def get_asset_context(hostname: str | None) -> dict | None:
    return _get_asset_context(hostname)
