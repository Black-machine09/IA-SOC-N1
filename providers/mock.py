"""
providers/mock.py — FASE 5

MockLLMProvider: permite correr o laboratório inteiro sem API key.
Gera 'summary' e 'recommended_actions' de forma determinística, SÓ a partir
dos valores já presentes em context — nunca inventa evidência nova. Não é
um gerador de texto aleatório: para o mesmo context, produz sempre o mesmo
resultado (importante para os testes da FASE 9).
"""

from __future__ import annotations

from providers.llm import LLMProvider

_ACTIONS_BY_CLASSIFICATION = {
    "TRUE_POSITIVE": [
        "Isolar a investigação para um analista N2 com acesso ao SIEM completo",
        "Preservar os logs relacionados antes de qualquer rotação/expurgo",
        "Confirmar com o utilizador/dono do ativo se a atividade foi legítima",
    ],
    "SUSPICIOUS": [
        "Monitorizar o indicador (IP/utilizador/host) por 24-48h",
        "Solicitar contexto adicional (ex: geolocalização, device compliance) se disponível",
    ],
    "FALSE_POSITIVE": [
        "Documentar a justificação no caso e fechar",
        "Confirmar periodicamente que a exceção (conta/ferramenta autorizada) continua válida",
    ],
    "INSUFFICIENT_DATA": [
        "Solicitar logs adicionais à fonte antes de qualquer decisão",
        "Não escalar nem fechar até existir evidência mínima",
    ],
}


class MockLLMProvider(LLMProvider):
    def analyze(self, prompt: str, context: dict) -> dict:
        alert = context["alert"]
        risk = context["risk"]
        classification = context["classification"]
        mitre = context.get("mitre_attack", [])
        correlation = context.get("correlation", {})

        mitre_str = ", ".join(f"{t['technique_id']} ({t['name']})" for t in mitre) or "nenhuma técnica mapeada com evidência suficiente"

        summary = (
            f"Alerta {alert['alert_id']} ({alert['rule_name']}) classificado como "
            f"{classification} com risk score {risk['score']}/100 ({risk['severity']}). "
            f"{correlation.get('event_count', 0)} evento(s) correlacionado(s). "
            f"Técnicas MITRE identificadas: {mitre_str}."
        )

        actions = list(_ACTIONS_BY_CLASSIFICATION.get(classification, []))

        return {
            "summary": summary,
            "recommended_actions": actions,
            "provider": "mock",
        }
