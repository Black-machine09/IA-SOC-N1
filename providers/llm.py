"""
providers/llm.py — FASE 5

Interface abstrata do provider de LLM. O agente (agents/soc_agent.py) só
conhece esta interface — nunca a API da Anthropic diretamente. Isso permite
trocar de provider (ou correr 100% offline com o MockLLMProvider) sem tocar
no resto do pipeline.
"""

from __future__ import annotations

from abc import ABC, abstractmethod


class LLMProvider(ABC):
    @abstractmethod
    def analyze(self, prompt: str, context: dict) -> dict:
        """Recebe um prompt e um dicionário de contexto (evidência real já
        coletada pelo pipeline — nunca gerado pelo próprio LLM) e devolve um
        dict com, no mínimo, as chaves 'summary' (str) e
        'recommended_actions' (list[str]).

        O LLM NUNCA decide risk_score, classification ou mitre_attack —
        essas chaves, mesmo que apareçam no dict devolvido, são ignoradas
        pelo agente (ver agents/soc_agent.py)."""
        raise NotImplementedError
