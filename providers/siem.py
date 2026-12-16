"""
providers/siem.py — FASE 10

Interface abstrata para integração com um SIEM. O MVP funciona inteiramente
com MockSIEMProvider (lê data/alerts.json — o "SIEM" do laboratório).

WazuhProvider consulta o Wazuh Indexer
(OpenSearch), que é o componente correto para consultar o volume de
alertas em Wazuh 4.x — a API do Manager (porta 55000) é para gestão
(agentes, regras, decoders), não para pesquisa de alertas em massa.

Os testes automatizados simulam a API HTTP. A conectividade com um Wazuh
real depende da rede, TLS e credenciais read-only configuradas localmente.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
import hashlib
import json
from urllib.parse import urlsplit

import requests
import urllib3

from config import settings
from services.alert_loader import load_alerts


class SIEMProvider(ABC):
    @abstractmethod
    def fetch_alerts(self, size: int = 100) -> list[dict]:
        raise NotImplementedError


class MockSIEMProvider(SIEMProvider):
    """SIEM simulado do laboratório: lê data/alerts.json como se fosse uma
    consulta a um SIEM real. É o provider usado em todo o MVP."""

    def fetch_alerts(self, size: int = 100) -> list[dict]:
        return load_alerts()[:size]


class WazuhConnectionError(Exception):
    """Levantado quando a ligação ao Wazuh Indexer falha (rede, auth, TLS,
    resposta inesperada). Nunca é engolida silenciosamente — quem chama
    fetch_alerts() deve decidir explicitamente o que fazer (ex: cair para
    MockSIEMProvider, ou abortar)."""


def _rescale_wazuh_level(level: int | None) -> int:
    """Wazuh usa rule.level de 0-15. O nosso SecurityAlert.severity é 0-100
    (ver agents/schemas.py). Reescala proporcionalmente, sem inventar
    precisão que os dados de origem não têm."""
    if level is None:
        return 0
    return max(0, min(100, round((level / 15) * 100)))


def _as_object(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def wazuh_timestamp_is_missing(payload: dict) -> bool:
    source = _as_object(payload.get("_source")) or payload
    return not bool(source.get("timestamp") or source.get("@timestamp"))


def _nested_value(data: dict, *keys: str) -> str | None:
    for key in keys:
        value = data.get(key)
        if value is not None and str(value).strip():
            return str(value)
    for parent in ("win", "windows"):
        event_data = _as_object(_as_object(data.get(parent)).get("eventdata"))
        for key in keys:
            value = event_data.get(key)
            if value is not None and str(value).strip():
                return str(value)
    event_data = _as_object(data.get("eventdata"))
    for key in keys:
        value = event_data.get(key)
        if value is not None and str(value).strip():
            return str(value)
    return None


def _wazuh_rule_level(rule: dict) -> int | None:
    value = rule.get("level")
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        return None
    try:
        level = int(value)
    except ValueError:
        return None
    return level if 0 <= level <= 15 else None


def _bounded_text(value: object, maximum: int) -> str | None:
    if value is None:
        return None
    text_value = str(value).strip()
    return text_value[:maximum] or None


def _wazuh_event_type(groups: list) -> str:
    aliases = {
        "authentication_failed": "authentication_failure",
        "authentication_failure": "authentication_failure",
        "authentication_successful": "authentication_success",
        "successful_login": "authentication_success",
        "authentication_success": "authentication_success",
        "process_creation": "process_creation",
        "network_port_scan": "network_port_scan",
        "port_scan": "network_port_scan",
        "network_connection": "network_connection",
    }
    for group in groups:
        normalized = str(group).lower()
        if normalized in aliases:
            return aliases[normalized]
    return _bounded_text(groups[0], 128) if groups else "wazuh_alert"


def _map_wazuh_source(source: dict, alert_id: str, raw_payload: dict) -> dict:
    rule = _as_object(source.get("rule"))
    agent = _as_object(source.get("agent"))
    data = _as_object(source.get("data"))
    groups = rule.get("groups")
    if isinstance(groups, str):
        groups = [groups]
    if not isinstance(groups, list):
        groups = []

    level = _wazuh_rule_level(rule)
    timestamp = source.get("timestamp") or source.get("@timestamp") or datetime.now(timezone.utc).isoformat()
    raw_log = source.get("full_log")
    if not isinstance(raw_log, str) or not raw_log:
        raw_log = json.dumps(raw_payload, ensure_ascii=False, sort_keys=True, default=str)

    return {
        "alert_id": alert_id,
        "timestamp": timestamp,
        "source": "Wazuh",
        "rule_id": _bounded_text(rule.get("id"), 64) or "unknown",
        "rule_name": _bounded_text(rule.get("description"), 256) or "Wazuh alert",
        "severity": _rescale_wazuh_level(level),
        "source_ip": _bounded_text(_nested_value(data, "srcip", "src_ip", "sourceIp", "ipAddress"), 64),
        "destination_ip": _bounded_text(_nested_value(data, "dstip", "dst_ip", "destinationIp", "destIp"), 64),
        "username": _bounded_text(_nested_value(data, "srcuser", "dstuser", "user", "targetUserName", "subjectUserName"), 128),
        "hostname": _bounded_text(agent.get("name") or data.get("hostname") or data.get("computerName"), 128),
        "event_type": _wazuh_event_type(groups),
        "raw_log": raw_log,
        "wazuh_rule_level": level,
        "raw_payload": raw_payload,
    }


def map_wazuh_alert_payload(payload: dict) -> dict:
    """Normaliza um alerta JSON recebido diretamente da integração Wazuh."""
    if not isinstance(payload, dict):
        raise ValueError("Wazuh alert must be a JSON object")
    canonical_payload = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
        allow_nan=False,
    )
    stable_id = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()[:58]
    source = _as_object(payload.get("_source")) or payload
    return _map_wazuh_source(source, f"WAZUH-{stable_id}", payload)


def _map_wazuh_hit_to_alert(hit: dict) -> dict:
    """Mapeia um hit bruto do Wazuh Indexer para o formato de dict que
    agents.schemas.SecurityAlert espera. Usa apenas .get() em cadeia —
    nunca assume um campo que pode não existir consoante o decoder Wazuh
    usado (varia muito entre regras)."""
    hit_data = _as_object(hit)
    source = _as_object(hit_data.get("_source"))
    return _map_wazuh_source(source, str(hit_data.get("_id") or ""), hit_data)


def _parse_alert_timestamp(ts) -> datetime:
    """Parseia o timestamp do alerta de forma tolerante — se vier em falta
    ou em formato inesperado, usa 'agora' como base da janela, em vez de
    rebentar a consulta ao Indexer."""
    if not ts:
        return datetime.now(timezone.utc)
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(timezone.utc)


def _map_wazuh_hit_to_log_event(hit: dict) -> dict:
    """Mapeia um hit do Wazuh Indexer para o formato de 'evento
    correlacionado' que services/correlation.py já sabe processar (mesmas
    chaves que data/logs.json: event_id, timestamp, source_ip,
    destination_ip, username, hostname, event_type, detail)."""
    source = hit.get("_source", {})
    rule = source.get("rule", {})
    agent = source.get("agent", {})
    data = source.get("data", {})
    groups = rule.get("groups") or []

    return {
        "event_id": hit.get("_id", ""),
        "timestamp": source.get("timestamp") or datetime.now(timezone.utc).isoformat(),
        "source_ip": data.get("srcip") or data.get("src_ip"),
        "destination_ip": data.get("dstip") or data.get("dst_ip"),
        "username": data.get("srcuser") or data.get("dstuser") or data.get("user"),
        "hostname": agent.get("name"),
        "event_type": groups[0] if groups else "wazuh_alert",
        "detail": rule.get("description", ""),
    }


class WazuhProvider(SIEMProvider):
    """Provider real, contra o Wazuh Indexer (OpenSearch REST API).

    Uso:
        provider = WazuhProvider()   # usa config.py / .env
        alerts = provider.fetch_alerts(size=50)

    Nunca lança para fora um erro de requests cru — tudo vira
    WazuhConnectionError, para o chamador poder decidir (ex: fallback)."""

    def __init__(
        self,
        base_url: str | None = None,
        username: str | None = None,
        password: str | None = None,
        index_pattern: str | None = None,
        verify_ssl: bool | None = None,
        timeout_seconds: int = 10,
    ) -> None:
        self.base_url = (base_url or settings.WAZUH_INDEXER_URL or "").rstrip("/")
        self.username = username or settings.WAZUH_USERNAME
        self.password = password or settings.WAZUH_PASSWORD
        self.index_pattern = index_pattern or settings.WAZUH_INDEX_PATTERN
        self.verify_ssl = (
            (settings.WAZUH_CA_BUNDLE or settings.WAZUH_VERIFY_SSL)
            if verify_ssl is None
            else verify_ssl
        )
        self.timeout_seconds = timeout_seconds

        if not self.base_url:
            raise WazuhConnectionError(
                "WAZUH_INDEXER_URL não configurado. Define o endpoint privado HTTPS no .env."
            )

        try:
            parsed_url = urlsplit(self.base_url)
            port = parsed_url.port
        except ValueError as exc:
            raise WazuhConnectionError("WAZUH_INDEXER_URL inválido.") from exc
        loopback_http = parsed_url.scheme == "http" and parsed_url.hostname in {"localhost", "127.0.0.1", "::1"}
        if (
            not parsed_url.hostname
            or parsed_url.username
            or parsed_url.password
            or (parsed_url.scheme != "https" and not loopback_http)
            or parsed_url.query
            or parsed_url.fragment
        ):
            raise WazuhConnectionError(
                "WAZUH_INDEXER_URL deve ser HTTPS e não pode conter credenciais, query ou fragmento."
            )
        if port is not None and not 1 <= port <= 65535:
            raise WazuhConnectionError("WAZUH_INDEXER_URL tem uma porta inválida.")
        if bool(self.username) != bool(self.password):
            raise WazuhConnectionError("Define WAZUH_USERNAME e WAZUH_PASSWORD em conjunto.")

        if self.verify_ssl is False:
            # Labs Wazuh usam quase sempre certificados self-signed. Desativar
            # a verificação é uma escolha explícita (WAZUH_VERIFY_SSL=false),
            # não um comportamento silencioso — mas suprimimos o warning
            # repetitivo do urllib3 para não poluir os logs.
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def _search_url(self) -> str:
        return f"{self.base_url}/{self.index_pattern}/_search"

    def _auth(self) -> tuple[str, str] | None:
        if self.username and self.password:
            return (self.username, self.password)
        return None

    def test_connection(self) -> bool:
        """Verificação leve de ligação — usa o endpoint de health do
        cluster. Devolve True/False; não levanta exceção (para scripts de
        diagnóstico correrem sem try/except)."""
        try:
            response = requests.get(
                f"{self.base_url}/_cluster/health",
                auth=self._auth(),
                verify=self.verify_ssl,
                timeout=self.timeout_seconds,
            )
            return response.status_code == 200
        except requests.RequestException:
            return False

    def fetch_alerts(self, size: int = 100) -> list[dict]:
        query = {
            "size": size,
            "sort": [{"timestamp": {"order": "desc"}}],
            "query": {"match_all": {}},
        }
        try:
            response = requests.post(
                self._search_url(),
                json=query,
                auth=self._auth(),
                verify=self.verify_ssl,
                timeout=self.timeout_seconds,
            )
        except requests.RequestException as exc:
            raise WazuhConnectionError(f"Falha ao ligar ao Wazuh Indexer em {self.base_url}: {exc}") from exc

        if response.status_code != 200:
            raise WazuhConnectionError(
                f"Wazuh Indexer devolveu HTTP {response.status_code}: {response.text[:300]}"
            )

        try:
            payload = response.json()
            hits = payload["hits"]["hits"]
        except (ValueError, KeyError) as exc:
            raise WazuhConnectionError(f"Resposta do Wazuh Indexer em formato inesperado: {exc}") from exc

        return [_map_wazuh_hit_to_alert(hit) for hit in hits]

    def fetch_related_events(self, alert: dict, window_minutes: int = 30, size: int = 50) -> list[dict]:
        """Consulta o Wazuh Indexer por eventos que partilham indicadores com
        `alert` (mesmo agent.name/hostname, ou mesmo utilizador, ou mesmo
        source_ip), dentro de uma janela temporal — o equivalente, para
        dados reais, de tools/log_tools.search_related_logs() sobre o
        laboratório. Nunca inventa correlação: se o alerta não tiver
        nenhum indicador aproveitável, devolve lista vazia sem consultar."""
        should: list[dict] = []
        if alert.get("hostname"):
            should.append({"term": {"agent.name": alert["hostname"]}})
        if alert.get("username"):
            should.append({
                "multi_match": {
                    "query": alert["username"],
                    "fields": ["data.srcuser", "data.dstuser", "data.user"],
                }
            })
        if alert.get("source_ip"):
            should.append({
                "multi_match": {
                    "query": alert["source_ip"],
                    "fields": ["data.srcip", "data.src_ip"],
                }
            })

        if not should:
            return []

        alert_ts = _parse_alert_timestamp(alert.get("timestamp"))
        start = (alert_ts - timedelta(minutes=window_minutes)).isoformat()
        end = (alert_ts + timedelta(minutes=window_minutes)).isoformat()

        query = {
            "size": size,
            "sort": [{"timestamp": {"order": "asc"}}],
            "query": {
                "bool": {
                    "must": [{"range": {"timestamp": {"gte": start, "lte": end}}}],
                    "should": should,
                    "minimum_should_match": 1,
                }
            },
        }

        try:
            response = requests.post(
                self._search_url(),
                json=query,
                auth=self._auth(),
                verify=self.verify_ssl,
                timeout=self.timeout_seconds,
            )
        except requests.RequestException as exc:
            raise WazuhConnectionError(f"Falha ao ligar ao Wazuh Indexer em {self.base_url}: {exc}") from exc

        if response.status_code != 200:
            raise WazuhConnectionError(
                f"Wazuh Indexer devolveu HTTP {response.status_code}: {response.text[:300]}"
            )

        try:
            hits = response.json()["hits"]["hits"]
        except (ValueError, KeyError) as exc:
            raise WazuhConnectionError(f"Resposta do Wazuh Indexer em formato inesperado: {exc}") from exc

        events = [_map_wazuh_hit_to_log_event(hit) for hit in hits]
        # nunca inclui o próprio alerta como "evento relacionado"
        return [e for e in events if e["event_id"] != alert.get("alert_id")]
