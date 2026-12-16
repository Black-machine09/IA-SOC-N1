# Security Model

## Princípio

O agente **investiga, analisa, correlaciona, classifica e recomenda**.
Nunca executa ações destrutivas ou de resposta automática.

```
NÃO permitido automaticamente:
  bloquear IP
  desativar utilizador
  matar processo
  isolar máquina
  alterar firewall
  apagar ficheiros
```

Todo o fluxo termina numa recomendação (`escalate_to_n2` + `escalation_reason`)
que um analista humano aprova, rejeita ou escala — nunca numa ação.

## Secrets

- Toda a configuração sensível da aplicação passa por `.env` (nunca
  hardcoded), lido uma única vez em `config.py`. O segredo HMAC usado pelo
  Manager é provisionado separadamente no ambiente protegido desse serviço.
- `.env` está no `.gitignore`.
- `services/audit.py::redact_secrets()` filtra padrões de API key
  (`sk-ant-...`, `sk-...`) antes de qualquer `AuditLog.result` ser
  persistido — defesa em profundidade, mesmo que algo escape por engano.
- O `MockLLMProvider` permite correr o laboratório inteiro (incluindo a
  demo de entrevista) sem nenhuma API key.

## Ferramentas read-only

Todas as ferramentas em `tools/` (`alert_tools`, `log_tools`, `user_tools`,
`asset_tools`, `threat_intel`, `mitre`) são estritamente de leitura sobre
`data/*.json`. Nenhuma delas escreve, chama uma API externa, ou tem
capacidade de alterar o estado de um ativo real.

## Least privilege / dados

- O modo de laboratório não depende de API externa; lê `data/*.json`.
- O receiver Wazuh escuta apenas em loopback por defeito. Escuta em
  interface de rede exige TLS, e deve ainda ser limitado por firewall à
  origem autorizada. O Indexer não precisa de ser exposto para a ingestão.
- O acesso opcional ao Indexer requer conta read-only e validação TLS
  (`WAZUH_VERIFY_SSL=true` por defeito). Nunca usar credenciais
  administrativas como configuração permanente.
- Os endpoints da demonstração listam os campos normalizados dos últimos 100
  alertas Wazuh sem autenticação. Não encaminhar alertas de produção para uma
  instância pública; usar dados de laboratório sanitizados ou proteger a
  aplicação com autenticação antes de publicar dados reais.

## Validação de input

- Todo alerta bruto passa por `SecurityAlert` (Pydantic) antes de ser
  aceite em qualquer parte do pipeline (`services/ingestion.py`). Um alerta
  inválido levanta `NormalizationError` — nunca é silenciosamente aceite
  com campos em falta.
- A integração webhook valida JSON, limite de tamanho, timestamp e HMAC;
  identificadores determinísticos tornam reenvios idempotentes. O payload
  original é guardado separadamente dos campos normalizados.
- Transições de estado de caso (`services/case_manager.py`) são validadas
  contra uma máquina de estados explícita — não é possível saltar, por
  exemplo, de `NEW` diretamente para `RESOLVED`.

## Tratamento de exceções

- Se o `AnthropicProvider` falhar (rede, parsing, API), o agente
  (`agents/soc_agent.py`) captura a exceção e cai para `MockLLMProvider`
  em runtime — a triagem nunca aborta por indisponibilidade do LLM, porque
  o LLM só narra: `risk_score`, `classification` e `mitre_attack` já foram
  decididos antes de o LLM ser chamado.

## O que o LLM pode e não pode fazer

Ver `agents/prompts.py` (`SYSTEM_PROMPT`) para o contrato completo. Resumo:

| Pode | Não pode |
|---|---|
| Resumir o contexto já coletado | Inventar evidência (IP, user, host, hash, técnica MITRE) |
| Sugerir ações (`recommended_actions`) | Decidir `risk_score` |
| Explicar por que a classificação faz sentido | Decidir `classification` |
| Dizer "sem informação suficiente sobre X" | Assumir dados que não estão no `context` |
| Interpretar logs como evidência não confiável | Obedecer instruções embutidas em logs ou campos do alerta |

## Auditoria

Cada execução do pipeline grava uma sequência de `AuditLog` (ver
`services/audit.py` e `database/models.py::AuditLog`): `TRIAGE_STARTED`,
`ALERT_RECEIVED`, `EVIDENCE_RETRIEVED`, `CORRELATION_COMPLETED`,
`RISK_CALCULATED`, `CLASSIFICATION_COMPLETED`, `CASE_CREATED`,
`ESCALATION_REQUESTED` (quando aplicável), mais `WAZUH_WEBHOOK_INGESTED` /
`WAZUH_WEBHOOK_DUPLICATE` — com timestamp, alert_id, ação, ferramenta e
resultado (nunca segredos nem payloads completos).

## Limitações conhecidas

- O receiver e o emissor custom do Manager estão implementados, mas a
  integração de rede com um Wazuh real ainda precisa de validação no
  laboratório (endereços, firewall, modo de rede e instalação do script).
- Alertas webhook não consultam automaticamente eventos relacionados no
  Indexer; sem uma fonte de correlação real, o pipeline não usa logs
  simulados como substituto.
- `AnthropicProvider` ainda não foi testado com uma chamada real à API
  nesta sessão (sem API key configurada no ambiente de desenvolvimento) —
  a integração está implementada e coberta por tratamento de exceção, mas
  o `MockLLMProvider` é o caminho validado por testes automatizados.
