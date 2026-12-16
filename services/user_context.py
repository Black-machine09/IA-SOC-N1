"""
services/user_context.py

Leitura de contexto de utilizador (data/users.json) para enriquecimento do alerta.
"""

from __future__ import annotations

import json

from config import settings


def _load_users() -> list[dict]:
    with open(settings.USERS_FILE, encoding="utf-8") as f:
        return json.load(f)


def get_user_context(username: str | None) -> dict | None:
    """Devolve o registo do utilizador em data/users.json, ou None se não
    houver username no alerta ou o utilizador não constar do laboratório."""
    if not username:
        return None
    for user in _load_users():
        if user["username"] == username:
            return user
    return None
