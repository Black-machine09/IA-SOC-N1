#!/usr/bin/env python3
"""
scripts/check_wazuh_connection.py

Corre ISTO NA TUA MÁQUINA (não no ambiente onde o projeto foi desenvolvido
— esse não tem acesso à tua rede local). Valida a ligação real ao teu
Wazuh Indexer e mostra os primeiros alertas mapeados para o formato do
projeto, para confirmares visualmente que o mapeamento faz sentido para os
teus dados reais.

Uso:
    1. Copia .env.example para .env e preenche:
         WAZUH_INDEXER_URL=https://<endpoint-privado-do-indexer>:9200
         WAZUH_USERNAME=<utilizador read-only>
         WAZUH_PASSWORD=<credencial do utilizador read-only>
         WAZUH_VERIFY_SSL=true
    2. pip install -r requirements.txt
    3. python scripts/check_wazuh_connection.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from providers.siem import WazuhConnectionError, WazuhProvider


def main() -> int:
    print("A testar ligação ao Wazuh Indexer configurado.")

    try:
        provider = WazuhProvider()
    except WazuhConnectionError as exc:
        print(f"❌ Configuração inválida: {exc}")
        return 1

    print("1) Cluster health check...")
    if provider.test_connection():
        print("   ✅ Ligação estabelecida.")
    else:
        print("   ❌ Não foi possível ligar. Verifica: IP/porta, VPN/rede, firewall, credenciais.")
        return 1

    print("2) A pedir os últimos 5 alertas...")
    try:
        alerts = provider.fetch_alerts(size=5)
    except WazuhConnectionError as exc:
        print(f"   ❌ Falha na pesquisa: {exc}")
        return 1

    if not alerts:
        print("   ⚠️  Ligação OK, mas 0 alertas devolvidos. Confirma o WAZUH_INDEX_PATTERN "
              "(default 'wazuh-alerts-*') e se já existem alertas nesse índice.")
        return 0

    print(f"   ✅ {len(alerts)} alerta(s) recebido(s) e mapeado(s):\n")
    for a in alerts:
        print(f"   - {a['alert_id']}: {a['rule_name']} (severity={a['severity']}, "
              f"source_ip={a['source_ip']}, hostname={a['hostname']})")

    print("\n3) A validar contra o schema do projeto (SecurityAlert)...")
    from agents.schemas import SecurityAlert
    for a in alerts:
        SecurityAlert(**a)
    print("   ✅ Todos os alertas passaram na validação Pydantic.")

    print("\nTudo pronto. Podes agora ligar este provider ao SOCTriageAgent.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
