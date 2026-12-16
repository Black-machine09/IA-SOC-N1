"""
providers/anthropic.py — FASE 5

AnthropicProvider: implementação real de LLMProvider usando a API da
Anthropic. Só é usado se LLM_PROVIDER=anthropic e ANTHROPIC_API_KEY estiver
definida (ver config.py) — caso contrário o agente cai para
MockLLMProvider (ver agents/soc_agent.get_llm_provider()).

O modelo NUNCA recebe instrução para inventar evidência: o system prompt
(agents/prompts.py) é explícito sobre usar apenas o context fornecido, e o
parsing aqui só aceita 'summary' e 'recommended_actions' — qualquer
'risk_score'/'classification'/'mitre_attack' que o modelo eventualmente
devolva é ignorado, porque essas decisões já foram tomadas
deterministicamente antes de chegar aqui.
"""

from __future__ import annotations

import json

from config import settings
from providers.llm import LLMProvider


class AnthropicProviderError(Exception):
    """Levantado quando a chamada à API falha ou a resposta não é o JSON esperado."""


class AnthropicProvider(LLMProvider):
    def __init__(self) -> None:
        if not settings.ANTHROPIC_API_KEY:
            raise AnthropicProviderError("ANTHROPIC_API_KEY não configurada.")
        try:
            import anthropic
        except ImportError as exc:  # pragma: no cover
            raise AnthropicProviderError("Pacote 'anthropic' não instalado.") from exc

        self._client = anthropic.Anthropic(
            api_key=settings.ANTHROPIC_API_KEY,
            timeout=30.0,
            max_retries=1,
        )
        self._model = settings.ANTHROPIC_MODEL

    def analyze(self, prompt: str, context: dict) -> dict:
        try:
            response = self._client.messages.create(
                model=self._model,
                max_tokens=1000,
                system=prompt,
                messages=[
                    {"role": "user", "content": json.dumps(context, default=str, ensure_ascii=False)}
                ],
            )
        except Exception as exc:  # noqa: BLE001 — qualquer falha de rede/API vira AnthropicProviderError
            raise AnthropicProviderError(f"Falha ao chamar a API da Anthropic: {exc}") from exc

        text_blocks = [block.text for block in response.content if getattr(block, "type", None) == "text"]
        raw_text = "\n".join(text_blocks).strip()

        cleaned = raw_text.removeprefix("```json").removeprefix("```").removesuffix("```").strip()

        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            raise AnthropicProviderError(f"Resposta do modelo não é JSON válido: {raw_text[:200]}") from exc

        if "summary" not in parsed or "recommended_actions" not in parsed:
            raise AnthropicProviderError(f"Resposta do modelo não contém as chaves esperadas: {parsed}")

        parsed["provider"] = "anthropic"
        return parsed
