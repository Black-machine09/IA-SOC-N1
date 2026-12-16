# INTERVIEW_DEMO.md — AI SOC N1 Triage Agent

## 1. O problema que o projeto resolve

Um SOC N1 recebe um volume grande de alertas de baixo/médio contexto e
precisa de, para cada um: recolher evidência, correlacionar eventos,
verificar reputação de IP, mapear MITRE ATT&CK, calcular risco e decidir se
escala para N2. Feito manualmente, isto é lento e inconsistente. Este
projeto automatiza a **coleta e estruturação** desse trabalho — a IA
acelera a triagem, mas não substitui o julgamento humano nem a decisão
final.

## 2. Arquitetura

```
data/*.json  →  tools/ (read-only)  →  services/ (lógica determinística)
                                              ↓
                                    agents/soc_agent.py (orquestrador)
                                              ↓
                                    providers/llm.py (Mock ou Anthropic)
                                              ↓
                                    TriageResult → Case (SQLite) + AuditLog
                                              ↓
                                    api/ (FastAPI backend)
                                              ↓
                                    frontend hospedado separadamente
```

Camadas: `tools/` só lê dados; `services/` contém toda a lógica de negócio
(correlação, risco, MITRE, classificação, casos, auditoria);
`providers/` isola o LLM e o SIEM atrás de interfaces (`LLMProvider`,
`SIEMProvider`); `agents/soc_agent.py` é o único módulo que conhece o
pipeline inteiro.

## 3. Fluxo de triagem N1

```
Alert → Normalization → Evidence → Correlation → Enrichment → MITRE
→ Risk Engine → Classification → AI Analysis (LLM) → TriageResult
→ Escalation recommendation → Case + Audit Log
```

Implementado literalmente assim em `agents/soc_agent.py::run_triage()`.

## 4. Onde a IA é utilizada

Só no passo "AI Analysis": o LLM recebe o `context` já montado (alerta,
correlação, enriquecimento, risk_score, classification, mitre_attack — todos
já decididos) e devolve `summary` (resumo em linguagem natural) e
`recommended_actions`. É a camada de comunicação/explicação, não de decisão.

## 5. Onde a IA NÃO é utilizada

- `risk_score` — `services/risk_engine.py`, 100% determinístico
- `classification` (TRUE_POSITIVE/FALSE_POSITIVE/SUSPICIOUS/INSUFFICIENT_DATA)
  — `services/classification.py`, regras explícitas
- `mitre_attack` — `services/mitre_mapper.py`, mapeamento por evidência
  explícita (event_type/raw_log), nunca pelo LLM
- `escalate_to_n2` — `agents/soc_agent.py::_decide_escalation()`, tabela
  determinística (classification, severity) → bool

## 6. Como o risk score funciona

Soma de `RiskFactor` (cada um com `points` e `reason`): severidade
original (peso 40%), criticidade do ativo, privilégio do utilizador
(conta de serviço autorizada **reduz** o score), volume de eventos
correlacionados, sucesso de login após falhas, execução de processo
sensível após login, reputação de IP (maliciosa soma, confiável subtrai),
padrão de login anómalo, amplitude de scan. Resultado sempre auditável:
`RiskResult.factors` mostra exatamente de onde veio cada ponto.

## 7. Como ocorre a correlação

`services/correlation.py::correlate_events()` recebe a cadeia de eventos já
filtrada por `tools/log_tools.search_related_logs()` (mesmo `alert_id`, ou
indicador partilhado — `source_ip`/`username`/`hostname` — dentro de uma
janela temporal) e analisa-a como sequência ordenada por tempo: conta
falhas de autenticação, deteta sucesso após rajada de falhas, deteta
execução de processo sensível após login, conta alvos distintos de scan.

## 8. MITRE ATT&CK

Base local em `data/mitre.json` (5 técnicas). `services/mitre_mapper.py`
mapeia por regras explícitas ligadas a evidência real: falhas de
autenticação → T1110, sucesso após falhas ou impossible travel → T1078,
PowerShell codificado → T1059.001, port scan → T1046. Cada técnica
mapeada carrega uma lista `evidence` — nunca aparece sem justificação.

## 9. Human-in-the-loop

O agente nunca age. `escalate_to_n2` é uma recomendação; um analista humano
aprova, rejeita ou escala manualmente. Nenhuma ação destrutiva (bloquear
IP, desativar conta, isolar host) está implementada em lado nenhum do
código — ver `docs/SECURITY_MODEL.md`.

## 10. Segurança

Ver `docs/SECURITY_MODEL.md` — secrets só via `.env`, redação de segredos
em audit logs, ferramentas read-only, validação de input via Pydantic,
fallback seguro do LLM (Anthropic → Mock em caso de falha), sem
dependência de API externa no MVP.

## 11. Limitações

- Dataset estático (6 cenários) — não há ingestão contínua real
- A integração Wazuh está implementada, mas a ligação de rede com Manager real
  ainda requer validação no laboratório
- `AnthropicProvider` implementado e coberto por tratamento de exceção,
  mas não testado nesta sessão com uma chamada real de API (sem chave
  configurada no ambiente) — o caminho validado por testes automatizados é
  o `MockLLMProvider`
- Confiança (`confidence`) é uma heurística baseada em completude de
  evidência, não uma probabilidade estatística validada

## 12. Como executar a demo

```bash
cd soc_ai_triage
pip install -r requirements-api.txt
uvicorn api.main:app --reload --port 8000
```

Abra `http://localhost:8000/docs` para explorar a API. O endpoint público
usa `MockLLMProvider` e os seis cenários sintéticos; não requer `.env` ou
chave de API Anthropic.

## 13. Roteiro de demonstração (5-10 min)

1. (1 min) Mostrar `README.md` — arquitetura e princípio "AI ≠ SOC"
2. (1 min) Abrir `/docs` e listar os alertas sintéticos
3. (2 min) Executar `POST /api/v1/alerts/ALERT-1001/triage` — mostrar TRUE_POSITIVE/HIGH/T1110,
   explicar que o score vem de `RiskFactor` auditáveis, não do LLM
4. (2 min) Executar triagem de `ALERT-1002` — mostrar CRITICAL, explicar por que
   subiu (privilégio + IP malicioso + processo sensível)
5. (2 min) Executar triagem de `ALERT-1006` (svc_scanner) — mostrar
   FALSE_POSITIVE, explicar a regra de autorização baseada em evidência
   real (`services/classification.py::_has_authorization_evidence`)
6. (1-2 min) Explicar a filosofia "mock first" / human-in-the-loop /
   security model e apontar a suite automatizada no diretório `tests/`

## 14. Perguntas técnicas prováveis

1. Por que o LLM não calcula o risk score?
2. Como garantes que o agente não inventa evidência?
3. Como decides quando escalar para N2?
4. O que acontece se a API da Anthropic cair a meio de uma demo?
5. Como testaste os 6 cenários sem uma chave de API real?
6. Por que SQLite e não Postgres?
7. Como evitarias falsos positivos em produção?
8. O que falta para integrar com Wazuh de verdade?
9. Como garantes que segredos não vazam para os logs?
10. Por que separaste `tools/` de `services/`?

## 15. Respostas curtas

1. Porque um LLM não é auditável nem determinístico — um SOC precisa de
   explicar exatamente por que um score é 82 e não 75. O `risk_engine.py`
   é uma soma de fatores com motivo explícito.
2. Toda ferramenta em `tools/` é read-only sobre `data/*.json`; quando não
   há dado, devolve `None`/lista vazia, nunca um valor inventado. O prompt
   do LLM proíbe explicitamente inventar evidência, e o LLM só recebe o
   `context` já montado — não tem acesso direto aos dados brutos.
3. Uma tabela determinística `(classification, severity) → bool` em
   `agents/soc_agent.py::_decide_escalation()` — TRUE_POSITIVE com
   HIGH/CRITICAL, ou SUSPICIOUS com CRITICAL.
4. O agente captura a exceção e cai para `MockLLMProvider` em runtime — a
   triagem continua (risk/classification/mitre já estavam decididos).
5. `MockLLMProvider` gera `summary`/`recommended_actions` deterministicamente
   a partir do `context` — os 88 testes automatizados cobrem todo o resto
   do pipeline sem depender de rede.
6. Simplicidade para o MVP/demo — `DATABASE_URL` no `.env` torna a troca
   para Postgres uma mudança de configuração, não de código.
7. Mais fontes de contexto (EDR, identity provider), threshold ajustável
   por ambiente, feedback loop do analista alimentando o risk engine.
8. Autenticação na API do Wazuh, mapeamento de campos para `SecurityAlert`,
   paginação/rate limiting — documentado em `providers/siem.py`.
9. `config.py` centraliza toda a leitura de `.env`;
   `services/audit.py::redact_secrets()` filtra padrões de API key antes
   de persistir qualquer `AuditLog.result`.
10. `tools/` = acesso a dados (sem lógica); `services/` = lógica de
    negócio. Separação clássica que facilita testar cada ferramenta
    isoladamente e trocar a fonte de dados (JSON → Wazuh) sem tocar na
    lógica de correlação/risco/classificação.
