"""
services/asset_context.py

Leitura de contexto de ativo (data/assets.json) para enriquecimento do alerta.
"""

from __future__ import annotations

import json

from config import settings


def _load_assets() -> list[dict]:
    with open(settings.ASSETS_FILE, encoding="utf-8") as f:
        return json.load(f)


def get_asset_context(hostname: str | None) -> dict | None:
    """Devolve o registo do ativo em data/assets.json, ou None se não houver
    hostname no alerta ou o ativo não constar do inventário do laboratório."""
    if not hostname:
        return None
    for asset in _load_assets():
        if asset["hostname"] == hostname:
            return asset
    return None
