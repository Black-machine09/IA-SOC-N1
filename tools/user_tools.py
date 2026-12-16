"""
tools/user_tools.py — FASE 3

Ferramenta read-only: contexto de utilizador (data/users.json).
"""

from __future__ import annotations

from services.user_context import get_user_context as _get_user_context


def get_user_context(username: str | None) -> dict | None:
    return _get_user_context(username)
