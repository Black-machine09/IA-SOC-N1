# AI SOC N1 TRIAGE AGENT

> Documento vivo. O projeto preserva o pipeline e os dados simulados. A
> ingestão por webhook Wazuh e os testes automatizados foram adicionados;
> a ligação de rede ao Wazuh real ainda precisa de validação no laboratório.

## Princípio central

```
AI ≠ SOC
```

A IA é uma camada de automação e assistência sobre um processo SOC clássico.
O `risk_score`, a `classification` e o `mitre_attack` são **sempre**
calculados/decididos por lógica determinística em Python — nunca pelo LLM.
O LLM apenas narra/interpreta um resultado já decidido. Ver
`INTERVIEW_DEMO.md` para o argumento completo e `docs/SECURITY_MODEL.md`
para os limites de segurança.

## Estado do projeto

| Fase | Conteúdo | Estado |
|---|---|---|
| 1 | Arquitetura, modelos, base de dados, dados simulados | ✅ Concluída |
| — | Frontend de demonstração | `frontend/`, servido pela própria API |
| 2 | Ingestão e normalização de alertas | ✅ Concluída |
| 3 | Ferramentas de evidência + correlação | ✅ Concluída |
| 4 | Risk engine + MITRE ATT&CK | ✅ Concluída |
| 5 | AI SOC Agent (Mock + Anthropic providers) | ✅ Concluída |
| 6 | Case management | ✅ Concluída |
| 7 | Dashboard | Interface servida pela aplicação |
| 8 | Segurança + audit logs | ✅ Concluída |
| 9 | Testes | ✅ Testes existentes + cobertura do webhook |
| 10 | Integração Wazuh | ✅ Receiver autenticado e custom integration; validação real no laboratório pendente |
| 11 | Demo de entrevista | ✅ Concluída — ver `INTERVIEW_DEMO.md` |

## Arquitetura

```
soc_ai_triage/
├── frontend/                 frontend estático independente (HTML/CSS/JS)
├── api/                      API FastAPI independente para frontend externo
├── Dockerfile                imagem de deploy apenas do backend
├── config.py                 configuração central (.env)
├── database/
│   ├── database.py           engine, sessão, init_db()
│   └── models.py             Alert, Case, AuditLog (SQLAlchemy)
├── agents/
│   ├── schemas.py            SecurityAlert, TriageResult, RiskResult, SecurityCase...
│   ├── prompts.py            system prompt do LLM (regras anti-invenção)
│   └── soc_agent.py           SOCTriageAgent — orquestrador do pipeline completo
├── tools/                    ferramentas read-only sobre data/*.json
│   ├── alert_tools.py, log_tools.py, user_tools.py
│   ├── asset_tools.py, threat_intel.py, mitre.py
├── services/                 lógica de negócio determinística
│   ├── ingestion.py           normalização + persistência (Fase 2)
│   ├── correlation.py         cadeia de eventos (Fase 3)
│   ├── enrichment.py          agregação de contexto (Fase 3)
│   ├── risk_engine.py         risk score auditável (Fase 4)
│   ├── mitre_mapper.py        mapeamento MITRE por evidência (Fase 4)
│   ├── classification.py      classificação determinística (Fase 4/5)
│   ├── case_manager.py        gestão de casos + máquina de estados (Fase 6)
│   ├── audit.py               audit log + redação de segredos (Fase 8)
│   ├── wazuh_webhook.py       receiver HTTP autenticado do Wazuh
│   └── alert_loader.py       leitura dos cenários e alertas persistidos
├── providers/
│   ├── llm.py                 interface LLMProvider
│   ├── mock.py                MockLLMProvider (offline, determinístico)
│   ├── anthropic.py           AnthropicProvider (real, com fallback seguro)
│   └── siem.py                SIEMProvider / MockSIEMProvider / WazuhProvider (real, testado com mocks)
├── data/                     dataset simulado dos 6 cenários (ver abaixo)
├── docs/
│   ├── SECURITY_MODEL.md      limites de segurança do agente
│   └── WAZUH_WEBHOOK.md       configuração de integração e diagnóstico
├── scripts/
│   ├── run_wazuh_webhook.py   serviço receiver
│   └── wazuh_custom_integration.py  emissor para o Wazuh Manager
├── tests/                    testes automatizados (laboratório + webhook)
├── INTERVIEW_DEMO.md         guia completo para a entrevista
├── requirements.txt, .env.example, .gitignore
```

## Os 6 cenários de demonstração (`data/`)

| Alerta | Cenário | Classificação | Severidade | MITRE |
|---|---|---|---|---|
| ALERT-1001 | Brute Force | TRUE_POSITIVE | HIGH (62) | T1110 |
| ALERT-1002 | Brute Force + login privilegiado | TRUE_POSITIVE | CRITICAL (100) | T1110, T1078, T1059.001 |
| ALERT-1003 | PowerShell codificado | TRUE_POSITIVE | CRITICAL (100) | T1110, T1078, T1059.001 |
| ALERT-1004 | Impossible Travel | SUSPICIOUS | MEDIUM (41) | T1078 |
| ALERT-1005 | Network Scan | SUSPICIOUS | MEDIUM (42) | T1046 |
| ALERT-1006 | Scan autorizado (false positive) | FALSE_POSITIVE | LOW (0) | T1046 |

O cenário 6 é a prova de que **o agente não classifica tudo como ataque** —
requisito explícito do projeto.

## Como correr

```bash
cd soc_ai_triage
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt

# Testes
python -m pytest -v

# Backend e frontend juntos em http://localhost:8000
uvicorn api.main:app --host 0.0.0.0 --port 8000

# Em outro terminal, configure WAZUH_WEBHOOK_SECRET no .env primeiro:
python scripts/run_wazuh_webhook.py
```

Para usar o `AnthropicProvider` real: copiar `.env.example` para `.env`,
definir `LLM_PROVIDER=anthropic` e `ANTHROPIC_API_KEY`. Sem isso, o sistema
cai automaticamente para `MockLLMProvider` — a demo nunca depende de rede.

### Frontend e API no mesmo serviço

O backend HTTP está em `api/main.py`, serve o frontend de `frontend/` na raiz
(`/`) e publica documentação OpenAPI em `/docs`. Inicia apenas o backend e abre
`http://localhost:8000`. A lista junta os alertas sintéticos com os últimos
100 alertas recebidos do Wazuh; o payload bruto não é devolvido. A triagem
também aceita alertas Wazuh persistidos e continua a usar `MockLLMProvider`.
O endpoint não aceita alertas arbitrários enviados por visitantes.

O frontend usa apenas HTML, CSS e JavaScript, sem build nem dependências npm.
O Dockerfile inclui agora essa pasta, pelo que o container de deploy também
serve a interface e a API no mesmo domínio.

| Método | Endpoint | Descrição |
|---|---|---|
| `GET` | `/health` | Verificação básica de disponibilidade. |
| `GET` | `/api/v1/alerts` | Lista alertas sintéticos e os últimos 100 alertas Wazuh normalizados. |
| `GET` | `/api/v1/alerts/{alert_id}` | Detalhe seguro do alerta. |
| `POST` | `/api/v1/alerts/{alert_id}/triage` | Executa triagem e devolve risco, classificação, evidência e recomendações. |

Chamadas repetidas de triagem reutilizam o caso já persistido. Configure uma
base de dados persistente na plataforma se os casos precisarem sobreviver a
reinícios.

Para construir e executar a imagem localmente:

```bash
docker build -t soc-triage-api .
docker run --rm -p 8000:8000 \
  -e DATABASE_URL=sqlite:////tmp/soc_triage.db \
  soc-triage-api
```

Em alojamento, use a base gerida/persistente oferecida pela plataforma em vez
de `/tmp`; a imagem executa como utilizador sem privilégios e não inclui `.env`
nem ficheiros `.db` locais.

## Risk Engine

100% determinístico (`services/risk_engine.py`). Cada ponto do score vem
de um `RiskFactor` com `points` + `reason` — nunca decidido pelo LLM.
Faixas: `0-29 LOW · 30-59 MEDIUM · 60-79 HIGH · 80-100 CRITICAL`.

## MITRE ATT&CK

Base local em `data/mitre.json` (5 técnicas). `services/mitre_mapper.py`
só atribui uma técnica quando há evidência real na cadeia correlacionada
— cada `MitreTechnique.evidence` é auditável.

## AI Agent

`agents/soc_agent.py::SOCTriageAgent.run_triage()` executa o pipeline
completo (ver `INTERVIEW_DEMO.md` secção 3). O LLM (`providers/`) só entra
depois de risco/classificação/MITRE já decididos — ver
`agents/prompts.py` para as regras anti-invenção impostas ao modelo.

## Security Model

Ver `docs/SECURITY_MODEL.md`. Resumo: nenhuma ação destrutiva automática,
secrets só via `.env` + redação em audit logs, ferramentas read-only,
fallback seguro do LLM.

## Wazuh Integration

O caminho recomendado é **Wazuh Manager custom integration → API hospedada**.
A API recebe `POST /api/v1/ingest/wazuh` com HMAC-SHA256, timestamp, nonce,
limite de tamanho e deduplicação. Configure no Manager a URL HTTPS pública do
backend. O receiver separado (`scripts/run_wazuh_webhook.py`) continua disponível
para laboratório local. O payload JSON Wazuh original fica
guardado em `alerts.raw_payload`; `wazuh_rule_level` mantém o nível original
0–15 e `severity` contém apenas a conversão de origem 0–100 usada pelo motor.
O `risk_score` é outro resultado independente calculado pela triagem.

O backend mantém o histórico do webhook na base de dados, mas esse histórico
é apresentado no painel através de campos normalizados e pode ser triado.
O provider opcional
`WazuhProvider` permite pesquisa/correlação direta no Indexer quando usado por
um cliente interno controlado; requer acesso de rede e conta read-only.
Alertas recebidos pelo webhook não são correlacionados com logs simulados.
O contexto de utilizadores/ativos/threat intelligence continua a vir dos
ficheiros locais até que inventário real seja configurado.

**Atenção ao alojamento público:** os campos normalizados dos alertas Wazuh
(incluindo IP, utilizador e hostname) ficam visíveis no painel/API sem login.
Usa apenas eventos de laboratório sanitizados num site público; não encaminhes
alertas reais de produção sem proteger a visualização com autenticação.

**Configuração passo a passo, TLS/rede, integração custom do Manager,
diagnóstico e payload simulado:** [docs/WAZUH_WEBHOOK.md](./docs/WAZUH_WEBHOOK.md).
Nenhum endereço IP do laboratório foi presumido. A ligação real ao Manager,
firewall, VM e endpoint Windows deve ser verificada no ambiente onde os
serviços serão executados; a cobertura usa um receiver HTTP local simulado e
respostas Indexer mockadas, sem ligar a um Manager ou endpoint reais.

## Testing

```bash
python -m pytest -v
```

**124 passed.** Cobertura: schemas (Fase 1), persistência (Fase 1),
integridade dos dados simulados (Fase 1), correlação (Fase 3/9), risk
engine determinístico + boundaries (Fase 4/9), ferramentas read-only +
mapeamento MITRE (Fase 3/4/9), os 6 cenários de ponta a ponta + caso de
`INSUFFICIENT_DATA` + agente com alerta inexistente (Fase 5/9), case
management + máquina de estados + audit log + redação de segredos
(Fase 6/8/9); Wazuh com respostas Indexer simuladas, receiver HTTP local,
alertas inválidos/replay/deduplicação, persistência compatível e fallback do
LLM (sem ligação a um Manager real).

## Limitations

Ver `INTERVIEW_DEMO.md` secção 11.

## Future Improvements

- Dashboard completo além do laboratório (Fase 7, se necessário)
- Feedback loop do analista alimentando o risk engine
- Mais fontes de threat intel / EDR
