"""
config.py

Ponto único de leitura de variáveis de ambiente.
Nenhum outro módulo deve chamar os.getenv() diretamente — tudo passa por aqui,
para que seja fácil auditar de onde vêm secrets e configurações (ver SECURITY_MODEL).
"""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

load_dotenv(BASE_DIR / ".env")


class Settings:
    """Configuração centralizada, carregada uma única vez no arranque."""

    # LLM
    LLM_PROVIDER: str = os.getenv("LLM_PROVIDER", "mock").lower()
    ANTHROPIC_API_KEY: str | None = os.getenv("ANTHROPIC_API_KEY") or None
    ANTHROPIC_MODEL: str = os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-6")

    # Base de dados
    DATABASE_URL: str = os.getenv("DATABASE_URL", f"sqlite:///{BASE_DIR / 'soc_triage.db'}")

    # Wazuh (FASE 10) — só usado se WazuhProvider for instanciado explicitamente.
    # O MVP funciona inteiramente com MockSIEMProvider, sem nenhuma destas variáveis.
    WAZUH_INDEXER_URL: str | None = os.getenv("WAZUH_INDEXER_URL") or None
    WAZUH_USERNAME: str | None = os.getenv("WAZUH_USERNAME") or None
    WAZUH_PASSWORD: str | None = os.getenv("WAZUH_PASSWORD") or None
    WAZUH_INDEX_PATTERN: str = os.getenv("WAZUH_INDEX_PATTERN", "wazuh-alerts-*")
    WAZUH_VERIFY_SSL: bool = os.getenv("WAZUH_VERIFY_SSL", "true").lower() == "true"
    WAZUH_CA_BUNDLE: str | None = os.getenv("WAZUH_CA_BUNDLE") or None

    # Receiver do webhook Wazuh (serviço HTTP independente da API).
    WEBHOOK_BIND_HOST: str = os.getenv("WEBHOOK_BIND_HOST", "127.0.0.1")
    WEBHOOK_PORT: int = int(os.getenv("WEBHOOK_PORT", "8765"))
    WEBHOOK_MAX_BODY_BYTES: int = int(os.getenv("WEBHOOK_MAX_BODY_BYTES", "1048576"))
    WEBHOOK_MAX_CLOCK_SKEW_SECONDS: int = int(os.getenv("WEBHOOK_MAX_CLOCK_SKEW_SECONDS", "300"))
    WEBHOOK_TLS_CERT: str | None = os.getenv("WEBHOOK_TLS_CERT") or None
    WEBHOOK_TLS_KEY: str | None = os.getenv("WEBHOOK_TLS_KEY") or None
    WAZUH_WEBHOOK_SECRET: str | None = os.getenv("WAZUH_WEBHOOK_SECRET") or None

    # Logging
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO").upper()

    # Origins allowed to call the separated browser frontend API.
    API_CORS_ORIGINS: list[str] = [
        origin.strip()
        for origin in os.getenv(
            "API_CORS_ORIGINS",
            "http://localhost:3000,http://127.0.0.1:3000",
        ).split(",")
        if origin.strip()
    ]

    # Dados locais do laboratório (nunca API externa nesta fase — ver PROMPT secção 7)
    ALERTS_FILE = DATA_DIR / "alerts.json"
    LOGS_FILE = DATA_DIR / "logs.json"
    USERS_FILE = DATA_DIR / "users.json"
    ASSETS_FILE = DATA_DIR / "assets.json"
    THREAT_INTEL_FILE = DATA_DIR / "threat_intel.json"
    MITRE_FILE = DATA_DIR / "mitre.json"

    def validate(self) -> list[str]:
        """Valida a configuração e devolve uma lista de avisos (não bloqueia o arranque)."""
        warnings: list[str] = []
        if self.LLM_PROVIDER == "anthropic" and not self.ANTHROPIC_API_KEY:
            warnings.append(
                "LLM_PROVIDER=anthropic mas ANTHROPIC_API_KEY não está definida. "
                "O sistema vai cair para MockLLMProvider."
            )
        if self.LLM_PROVIDER not in ("mock", "anthropic"):
            warnings.append(
                f"LLM_PROVIDER='{self.LLM_PROVIDER}' desconhecido. Usando 'mock'."
            )
        return warnings


settings = Settings()
