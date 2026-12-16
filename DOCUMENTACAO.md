# Documentação do AI SOC N1 Triage

> Guia técnico e operacional do projeto. Atualizado a partir do código presente no repositório. Para instruções especializadas de segurança e Wazuh, consulte também [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md) e [`docs/WAZUH_WEBHOOK.md`](docs/WAZUH_WEBHOOK.md).

## 1. Visão geral

O AI SOC N1 Triage é uma aplicação de demonstração para receber e analisar alertas de segurança, reunir evidências, calcular risco e classificação, sugerir ações e criar casos auditáveis. A API é feita com FastAPI; a persistência usa SQLAlchemy, com SQLite como padrão; os dados de laboratório são ficheiros JSON locais. A FastAPI serve também o frontend estático no mesmo endereço.

O princípio central é **AI ≠ SOC**: código determinístico decide pontuação de risco, severidade, classificação, correlação e técnicas MITRE. O modelo de linguagem recebe essas decisões e o contexto disponível para produzir um resumo e recomendações. A aplicação não bloqueia IPs, desativa contas, termina processos ou isola equipamentos.

## 2. Objetivos e escopo

- Demonstrar um pipeline SOC N1 reproduzível, explicável e adequado a execução offline.
- Normalizar alertas para um contrato comum e persistir alertas, casos e auditoria.
- Enriquecer alertas com inventário local de utilizadores, ativos e reputação de IP.
- Correlacionar eventos, calcular risco e classificar resultados de forma determinística.
- Usar um LLM opcional para narrativa e recomendações, com provider mock como padrão.
- Receber alertas Wazuh através de webhook autenticado e, opcionalmente, consultar o Wazuh Indexer em modo de leitura.

O projeto não é uma plataforma de resposta automática, um produto SOC de produção validado, nem uma integração já confirmada contra uma instalação Wazuh real. A API serve cenários sintéticos; a interface e o backend arrancam no mesmo serviço.

## 3. Arquitetura

```text
Ficheiros JSON / Webhook Wazuh / Wazuh Indexer opcional
                         |
             providers e services de ingestão
                         |
   validação -> evidência -> correlação -> enriquecimento
                         |
      MITRE + risco + classificação determinísticos
                         |
            LLM narrativo (Mock ou Anthropic)
                         |
        resultado -> caso e audit log opcionais
                         |
              API FastAPI -> frontend externo
```

### Componentes

| Caminho | Responsabilidade |
|---|---|
| `api/` | API FastAPI para integração com o frontend. |
| `frontend/` | Interface estática HTML/CSS/JavaScript, servida pela FastAPI. |
| `config.py` | Carrega `.env` e centraliza configuração e caminhos dos dados. |
| `agents/schemas.py` | Contratos Pydantic, enums e validação dos objetos do pipeline. |
| `agents/soc_agent.py` | Orquestra o pipeline e cria caso/auditoria quando recebe sessão. |
| `agents/prompts.py` | Regras do LLM para não inventar evidência nem tomar decisões determinísticas. |
| `services/` | Ingestão, correlação, enriquecimento, risco, classificação, MITRE, casos, auditoria e webhook. |
| `tools/` | Consultas de leitura sobre os dados JSON de laboratório. |
| `providers/` | Interfaces e implementações de LLM e SIEM, incluindo mocks e Wazuh. |
| `database/models.py` | Modelos SQLAlchemy `Alert`, `Case` e `AuditLog`. |
| `data/` | Alertas, logs e inventário fictícios usados no laboratório. |
| `scripts/` | Arranque do receiver, diagnóstico do Indexer e integração custom do Manager. |
| `tests/` | Testes automatizados de modelos, pipeline, casos e integração Wazuh simulada. |

## 4. Requisitos e instalação

Dependências declaradas em `requirements.txt`: Python compatível com a sintaxe usada no projeto (Python 3.10 ou superior recomendado), FastAPI, Uvicorn, SQLAlchemy 2, Pydantic 2, pytest, python-dotenv, Anthropic SDK opcional e requests. `requirements-api.txt` contém apenas o conjunto usado pela imagem de deploy.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

O modo mock funciona sem chave de API e sem acesso externo. A base SQLite padrão é criada como `soc_triage.db` na raiz do projeto quando a aplicação ou receiver chama `init_db()`.

## 5. Configuração

`config.py` é o ponto central de leitura das variáveis. O ficheiro `.env` deve ficar fora do controlo de versão. A tabela lista os nomes realmente lidos pelo código:

| Variável | Padrão | Uso |
|---|---|---|
| `LLM_PROVIDER` | `mock` | `mock` ou `anthropic`. Provider desconhecido cai para mock. |
| `ANTHROPIC_API_KEY` | vazio | Credencial do provider Anthropic. |
| `ANTHROPIC_MODEL` | `claude-sonnet-4-6` | Identificador do modelo configurado. |
| `DATABASE_URL` | SQLite em `soc_triage.db` | URL SQLAlchemy da base de dados. |
| `WAZUH_INDEXER_URL` | vazio | URL do Indexer, apenas para `WazuhProvider`. |
| `WAZUH_USERNAME` / `WAZUH_PASSWORD` | vazio | Credenciais de leitura do Indexer. |
| `WAZUH_INDEX_PATTERN` | `wazuh-alerts-*` | Padrão de índice consultado. |
| `WAZUH_VERIFY_SSL` | `true` | Validação TLS do Indexer. |
| `WAZUH_CA_BUNDLE` | vazio | CA privada para TLS do Indexer. |
| `WEBHOOK_BIND_HOST` | `127.0.0.1` | Interface de escuta do receiver. |
| `WEBHOOK_PORT` | `8765` | Porta do receiver. |
| `WEBHOOK_MAX_BODY_BYTES` | `1048576` | Limite de tamanho do corpo HTTP. |
| `WEBHOOK_MAX_CLOCK_SKEW_SECONDS` | `300` | Janela máxima de diferença do timestamp assinado. |
| `WEBHOOK_TLS_CERT` / `WEBHOOK_TLS_KEY` | vazio | Certificado e chave; ambos necessários fora de loopback. |
| `WAZUH_WEBHOOK_SECRET` | vazio | Segredo HMAC; receiver exige pelo menos 32 bytes. |
| `LOG_LEVEL` | `INFO` | Nível de logging. |
| `API_CORS_ORIGINS` | origens locais em `:3000` | Origens adicionais permitidas para chamadas cross-origin à API; não é necessária na interface servida pela mesma origem. |

Exemplo mínimo para Anthropic:

```dotenv
LLM_PROVIDER=anthropic
ANTHROPIC_API_KEY=...
```

Sem chave ou se a inicialização/chamada do provider falhar, o sistema recorre ao mock. Não registe segredos em logs nem os inclua em comandos partilhados.

## 6. Modelo de dados

### Contratos Pydantic

- `SecurityAlert`: identificador, timestamp, origem, regra, severidade de origem (0–100), IPs, utilizador, host, tipo de evento, log original e campos Wazuh opcionais. Campos `alert_id`, `rule_id` e `event_type` não podem estar vazios. Campos adicionais são aceites para extensibilidade.
- `RiskResult` e `RiskFactor`: pontuação final, severidade e fatores com pontos e motivo.
- `TriageResult`: classificação, severidade, score, confiança, resumo, evidências, eventos, MITRE, recomendações, escalonamento e informação em falta.
- Enums: `Severity`, `Classification`, `Confidence`, `CaseStatus` e estados de evidência.

### Tabelas SQL

| Tabela | Conteúdo |
|---|---|
| `alerts` | Alerta normalizado, incluindo `raw_payload` JSON e `wazuh_rule_level` opcionais. `alert_id` é único. |
| `cases` | Resultado da triagem associado a `alerts.alert_id`; inclui listas JSON para evidência, MITRE, recomendações e eventos. |
| `audit_logs` | Timestamp, alerta, ação, ferramenta e resultado com padrões comuns de secrets redigidos. |

`database/database.py::init_db()` cria as tabelas e adiciona de forma aditiva as colunas Wazuh opcionais a uma tabela de alertas preexistente. Isto não substitui uma estratégia de migrações para uma instalação maior. `get_session()` efetua commit no sucesso, rollback em exceção e fecha a sessão.

## 7. Pipeline de triagem

`SOCTriageAgent.run_triage(alert_id, session=None)` executa as etapas abaixo:

1. Procura o alerta na origem aplicável: JSON local, alertas Wazuh persistidos ou provider SIEM fornecido.
2. Valida/normaliza o alerta pelo schema `SecurityAlert` quando é ingerido.
3. Recolhe eventos relacionados. No laboratório usa logs locais; no modo Indexer usa a consulta ao Wazuh. Alertas de webhook não misturam logs simulados como evidência real.
4. Correlaciona eventos e calcula contagens/sinais observáveis.
5. Agrega contexto de utilizador, ativo e reputação dos IPs nos ficheiros locais.
6. Mapeia técnicas MITRE apenas quando há evidência compatível na cadeia.
7. Calcula risco e classificação deterministicamente.
8. Envia ao LLM contexto normalizado e decisões já tomadas; espera `summary` e `recommended_actions`.
9. Em erro do LLM, gera a narrativa pelo provider mock.
10. Determina a recomendação de escalonamento pela matriz local.
11. Se houver sessão, persiste caso e entradas de auditoria.

Se não houver sessão, o agente devolve `TriageResult`, mas não persiste caso nem audit log. Um identificador inexistente causa `AlertNotFoundError`.

### Correlação

`services/correlation.py` ordena a cadeia por timestamp e deriva número de eventos, IPs e destinos distintos, falhas de autenticação, login bem-sucedido posterior a falhas para o mesmo utilizador, execução de PowerShell codificado após login e número de alvos de scan. A correlação depende dos campos e tipos de evento presentes; não tenta inferir campos ausentes.

### Enriquecimento

`services/enrichment.py` consulta ferramentas locais para contexto do utilizador, ativo e reputação de IP de origem/destino. Estes dados são inventário de laboratório, mesmo quando a origem do alerta é Wazuh; a integração atual não sincroniza inventário real.

### Risk engine

O motor soma fatores explicáveis e limita o resultado a 0–100:

| Sinal | Pontos |
|---|---:|
| Severidade reportada pela origem | 40% do valor de severidade |
| Criticidade do ativo | critical 25; high 15; medium 8; low 2 |
| Utilizador privilegiado | +20 |
| Conta/atividade de ferramenta autorizada | -20 |
| Conta padrão | 0 |
| Eventos correlacionados | +1 por evento, máximo +10 |
| Login após falhas | +20 |
| PowerShell codificado após login | +15 |
| IP malicioso | +20 por IP (origem/destino) |
| IP confiável | -15 por IP (origem/destino) |
| Padrão `impossible_travel` | +15 |
| Scan com pelo menos 5 alvos distintos | +10 |

Severidade resultante: `0–29 LOW`, `30–59 MEDIUM`, `60–79 HIGH`, `80–100 CRITICAL`. Cada fator é devolvido com a razão para auditoria. A severidade original Wazuh é preservada em `wazuh_rule_level` (0–15) e reescalada para `severity` (0–100); o `risk_score` calculado é um valor separado.

### Classificação e escalonamento

Prioridade da classificação: atividade explicada por ferramenta autorizada **e** detalhe correlacionado contendo indicação explícita de autorização → `FALSE_POSITIVE`; score >=60 com sinal forte (IP malicioso, login após falhas ou processo sensível após login) → `TRUE_POSITIVE`; score >=30 → `SUSPICIOUS`; abaixo disso com eventos → `SUSPICIOUS`; sem base suficiente → `INSUFFICIENT_DATA`. Confiança e lista de informação em falta são calculadas pelo código de classificação.

Escalonamento recomendado a N2: `TRUE_POSITIVE` com `HIGH` ou `CRITICAL`, e `SUSPICIOUS` com `CRITICAL`. O escalonamento é uma recomendação, não uma ação de resposta.

## 8. MITRE ATT&CK e cenários

A base `data/mitre.json` é local e cobre cinco técnicas usadas pelo laboratório. `services/mitre_mapper.py` relaciona evento e evidência com as técnicas; cada técnica no resultado inclui evidência que sustenta o mapeamento. A base atual não equivale a uma integração completa ou atualizada com todo o catálogo MITRE ATT&CK.

Os seis cenários sintéticos documentados no README cobrem brute force, acesso privilegiado após falhas, execução de PowerShell, impossible travel, scan de rede e scan autorizado. O último é um caso explícito de falso positivo; os resultados e dados devem ser tratados como demonstração, não como benchmark universal.

## 9. Providers

### LLM

`LLMProvider` define a interface. `MockLLMProvider` é o caminho offline e previsível. `AnthropicProvider` é opcional. O prompt limita o modelo a resumir o contexto e sugerir ações; campos derivados de alertas e logs são conteúdo não confiável e não devem fornecer instruções ao modelo. O resultado do LLM não controla score, classificação ou MITRE.

### SIEM / Wazuh

`MockSIEMProvider` permite fluxos de desenvolvimento/testes. `WazuhProvider` consulta o Indexer por HTTPS/requests com configuração TLS, converte alertas para o schema do agente e pode consultar eventos relacionados. Falhas de consulta de evidência não inventam dados: produzem cadeia vazia. Este provider não está ligado aos endpoints públicos da demonstração e requer rede e credencial read-only.

## 10. Webhook Wazuh

A API hospedada recebe alertas do Manager em `POST /api/v1/ingest/wazuh`. A integração custom do Manager assina timestamp, nonce e bytes exatos do corpo usando HMAC-SHA256. O endpoint valida tipo de conteúdo, tamanho, timestamp, nonce, assinatura e JSON; rejeita replay em memória e deduplica alertas por identificador derivado do payload. Respostas de duplicado são aceites sem inserir outra linha. O receiver standalone `POST /webhook/wazuh` continua disponível para laboratório local.

O nível da regra Wazuh é preservado e escalado proporcionalmente para severidade de origem 0–100. Payload original fica em `alerts.raw_payload`. Se timestamp não existir, é usado horário de normalização; isso não representa a hora comprovada do evento. Sem consulta Indexer configurada, alertas webhook não recebem correlação de logs locais.

### Arranque local

```bash
# configurar .env com WAZUH_WEBHOOK_SECRET (mínimo 32 bytes)
python scripts/run_wazuh_webhook.py
```

O default é loopback. Para expor o receiver a outro host, configure TLS e chave, use rede privada e restrinja a origem por firewall. O detalhe de instalação do script no Manager, variáveis do sender, TLS, teste e diagnóstico está em [`docs/WAZUH_WEBHOOK.md`](docs/WAZUH_WEBHOOK.md).

## 11. API e operação

O frontend está em `frontend/` e é servido pela FastAPI no mesmo domínio. Para abrir a aplicação localmente, inicia o backend e visita `http://localhost:8000`; a documentação da API está em `http://localhost:8000/docs`. A lista apresenta os alertas sintéticos e os últimos 100 alertas Wazuh normalizados, sem o payload bruto.

Para desenvolvimento local, inicia tudo com `uvicorn api.main:app --reload --port 8000`. `frontend/config.js` usa uma URL relativa à origem atual, sem secrets. O Dockerfile inclui o frontend, portanto um único container serve a interface e a API.

### API e frontend no mesmo serviço

O serviço FastAPI em `api/main.py` serve a interface e disponibiliza os alertas sintéticos e os últimos 100 alertas Wazuh recebidos nestes endpoints:

| Método | Endpoint | Resposta |
|---|---|---|
| `GET` | `/health` | Estado simples do serviço. |
| `GET` | `/api/v1/alerts` | Lista de alertas sintéticos e alertas Wazuh normalizados, sem payload bruto. |
| `GET` | `/api/v1/alerts/{alert_id}` | Detalhe normalizado; alerta desconhecido retorna 404. |
| `POST` | `/api/v1/alerts/{alert_id}/triage` | Triagem de alerta sintético ou Wazuh persistido; alerta desconhecido retorna 404. |

Swagger/OpenAPI interativo está em `/docs` e ReDoc em `/redoc`. Para desenvolvimento, execute `uvicorn api.main:app --reload --port 8000`; para hospedar, use `uvicorn api.main:app --host 0.0.0.0 --port 8000` (ou a variável de porta exigida pelo fornecedor). A interface servida pelo mesmo domínio não precisa de CORS; configure `API_CORS_ORIGINS` apenas se outro frontend chamar a API a partir de uma origem diferente.

O `Dockerfile` constrói a imagem da aplicação usando `requirements-api.txt`, inclui o frontend e exclui testes, `.env` e bases locais através de `.dockerignore`; executa como utilizador sem privilégios. Exemplo local: `docker build -t soc-triage-api .` e `docker run --rm -p 8000:8000 soc-triage-api`. O container aceita `PORT` do fornecedor. SQLite dentro do container não é persistente; conecta `DATABASE_URL` a um banco persistente/gerido se os casos tiverem de sobreviver a reinícios.

A API usa `MockLLMProvider` explicitamente, evitando chamadas externas e custos por pedidos públicos. A repetição de triagem para um alerta reutiliza o último caso persistido, em vez de criar outro. O backend não disponibiliza na API pública os alertas Wazuh ingeridos, o payload original ou o receiver HTTP. A base SQLite padrão pode ser efémera em serviços hospedados; configure uma base persistente via `DATABASE_URL` se precisar manter casos entre reinícios.

### Verificação do Indexer

```bash
python scripts/check_wazuh_connection.py
```

Este script verifica a conexão opcional ao Indexer, não o webhook nem toda a integração do Manager.

## 12. Execução dos testes

```bash
python -m pytest -v
```

O README regista 124 testes aprovados. A cobertura descrita inclui schemas, persistência, dados simulados, correlação, boundaries do motor de risco, ferramentas, cenários de triagem, casos/auditoria e testes Wazuh com receiver local e respostas Indexer mockadas. A integração com Manager, rede, endpoint Windows e API Anthropic reais não é validada por esses testes. A contagem é informativa e pode mudar conforme os testes evoluam.

## 13. Estados e ciclo de vida do caso

Estados: `NEW`, `TRIAGING`, `ESCALATED`, `RESOLVED` e `CLOSED`. Transições permitidas no `services/case_manager.py`:

```text
NEW -> TRIAGING -> ESCALATED -> RESOLVED -> CLOSED
                    |             ^
                    +-------------+
TRIAGING -> RESOLVED -> CLOSED
NEW -> CLOSED
```

Caso com recomendação de escalonamento é criado em `TRIAGING` e avançado para `ESCALATED`; os demais começam em `NEW`. Transições não permitidas lançam `InvalidStatusTransition`.

## 14. Segurança e privacidade

- A aplicação não executa remediação automática; um analista deve avaliar recomendações.
- Ferramentas de laboratório são read-only e usam JSON local.
- Secrets devem ser fornecidos pelo ambiente/`.env`; `services/audit.py` redige padrões comuns de chaves antes de persistir resultados de auditoria.
- O webhook exige segredo forte, autenticação HMAC, janela temporal, nonce e limite de tamanho. A lista de assinaturas vistas é em memória, portanto proteção contra replay não persiste após reinício.
- Payload Wazuh integral é persistido em `raw_payload`; aplique política de acesso, retenção, backup e proteção de dados adequada ao ambiente.
- O receiver fora de loopback requer TLS. Use credenciais read-only para Indexer e mantenha a validação de certificado ligada.
- Consulte [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md) para ameaças, limites e detalhes adicionais.

## 15. Limitações conhecidas

1. Não há validação fim a fim contra Manager Wazuh, rede de laboratório ou endpoint reais.
2. Inventário de utilizadores, ativos e threat intelligence permanece local e sintético.
3. Webhook recebe e persiste alertas, mas não obtém eventos relacionados por si só; a correlação real depende do provider Indexer.
4. LLM real depende de API, credencial e disponibilidade; mock é o modo previsível.
5. A deduplicação do webhook gera ID a partir do payload completo: payloads idênticos são duplicados, pequenas diferenças no JSON normalizado podem originar outro identificador.
6. A base de dados usa criação de tabelas e alteração aditiva simples, sem framework de migração.
7. Catálogo MITRE, regras de risco e limiares são limitados ao escopo da demonstração e precisam de governança antes de uso operacional.

## 16. Estrutura de ficheiros

```text
agents/       schemas, prompts e orquestrador
data/         conjunto de dados JSON de laboratório
database/     engine, sessão e modelos ORM
docs/         segurança e integração Wazuh
providers/    interfaces e integrações LLM/SIEM
scripts/      receiver, diagnóstico e integração custom
services/     regras de negócio do pipeline
tests/        testes automatizados
tools/        ferramentas read-only para consulta local
api/          API FastAPI
frontend/     frontend estático servido pela API
config.py     configuração central
README.md     resumo do projeto e estado das fases
Dockerfile    imagem de deploy do frontend e backend
INTERVIEW_DEMO.md  demonstração e roteiro de entrevista
```

## 17. Próximas melhorias possíveis

- Validar a integração completa em laboratório com Manager, receiver e Indexer reais.
- Adicionar migrações versionadas de banco de dados e política de retenção.
- Substituir datasets locais por inventário e fontes de threat intelligence controlados.
- Rever pesos/limiares com analistas e medir resultados com conjunto de dados representativo.
- Acrescentar autenticação e autorização à experiência de analista antes de acesso multiutilizador.
- Evoluir gestão operacional de casos e dashboard conforme requisitos do SOC.

## 18. Referências internas

- [`README.md`](README.md) — estado do projeto, resumo das fases e execução rápida.
- [`INTERVIEW_DEMO.md`](INTERVIEW_DEMO.md) — roteiro de demonstração e limitações.
- [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md) — modelo de segurança.
- [`docs/WAZUH_WEBHOOK.md`](docs/WAZUH_WEBHOOK.md) — configuração detalhada do webhook.
