"""
tests/test_wazuh_provider.py — FASE 9/10

Testa WazuhProvider com respostas HTTP simuladas (unittest.mock) — nunca
liga à rede de verdade. Isto prova que a lógica de mapeamento e tratamento
de erros está correta; NÃO prova que o teu Wazuh real responde da mesma
forma (isso só se valida com scripts/check_wazuh_connection.py, correndo
na tua própria máquina com acesso à tua rede).
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
import requests

from agents.schemas import SecurityAlert
from config import settings
from providers.siem import MockSIEMProvider, WazuhConnectionError, WazuhProvider, _map_wazuh_hit_to_alert, _rescale_wazuh_level


SAMPLE_HIT = {
    "_id": "wazuh-alert-abc123",
    "_source": {
        "timestamp": "2026-08-11T10:00:00.000Z",
        "full_log": "Aug 11 10:00:00 sshd[1234]: Failed password for root from 45.155.205.233",
        "rule": {"id": "5710", "description": "sshd: authentication failed", "level": 5, "groups": ["authentication_failed"]},
        "agent": {"name": "SRV-WEB01", "ip": "10.10.2.20"},
        "data": {"srcip": "45.155.205.233", "srcuser": "root"},
    },
}


class TestMockSIEMProvider:
    def test_fetch_alerts_returns_lab_dataset(self):
        provider = MockSIEMProvider()
        alerts = provider.fetch_alerts()
        assert len(alerts) == 6

    def test_fetch_alerts_respects_size(self):
        provider = MockSIEMProvider()
        alerts = provider.fetch_alerts(size=2)
        assert len(alerts) == 2


class TestWazuhFieldMapping:
    def test_rescale_wazuh_level_bounds(self):
        assert _rescale_wazuh_level(0) == 0
        assert _rescale_wazuh_level(15) == 100
        assert _rescale_wazuh_level(None) == 0
        assert 0 <= _rescale_wazuh_level(7) <= 100

    def test_map_hit_produces_valid_security_alert(self):
        mapped = _map_wazuh_hit_to_alert(SAMPLE_HIT)
        # deve validar sem erro contra o schema real do projeto
        alert = SecurityAlert(**mapped)
        assert alert.alert_id == "wazuh-alert-abc123"
        assert alert.source_ip == "45.155.205.233"
        assert alert.hostname == "SRV-WEB01"
        assert alert.severity == round(5 / 15 * 100)

    def test_map_hit_handles_missing_optional_fields_gracefully(self):
        minimal_hit = {"_id": "x1", "_source": {"rule": {}, "timestamp": "2026-08-11T10:00:00Z"}}
        mapped = _map_wazuh_hit_to_alert(minimal_hit)
        alert = SecurityAlert(**mapped)  # não deve levantar, mesmo com quase tudo em falta
        assert alert.source_ip is None
        assert alert.hostname is None


class TestWazuhProviderConnection:
    @pytest.fixture(autouse=True)
    def _isolate_host_wazuh_config(self, monkeypatch):
        # A .env do anfitrião pode configurar o Indexer real; estes testes
        # validam o comportamento sem configuração, por isso isolam-na.
        monkeypatch.setattr(settings, "WAZUH_INDEXER_URL", None)
        monkeypatch.setattr(settings, "WAZUH_USERNAME", None)
        monkeypatch.setattr(settings, "WAZUH_PASSWORD", None)

    def test_missing_base_url_raises_immediately(self):
        with pytest.raises(WazuhConnectionError):
            WazuhProvider(base_url=None)

    def test_rejects_insecure_or_credential_bearing_indexer_urls(self):
        with pytest.raises(WazuhConnectionError):
            WazuhProvider(base_url="http://indexer.example:9200")

        with pytest.raises(WazuhConnectionError) as exc:
            WazuhProvider(base_url="https://user:test-password@indexer.example:9200")
        assert "test-password" not in str(exc.value)

    def test_requires_indexer_username_and_password_as_a_pair(self):
        with pytest.raises(WazuhConnectionError, match="em conjunto"):
            WazuhProvider(base_url="https://indexer.example:9200", username="read-only")

    @patch("providers.siem.requests.post")
    def test_fetch_alerts_success(self, mock_post):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"hits": {"hits": [SAMPLE_HIT]}}
        mock_post.return_value = mock_response

        provider = WazuhProvider(base_url="https://fake-wazuh:9200", username="admin", password="admin")
        alerts = provider.fetch_alerts(size=10)

        assert len(alerts) == 1
        assert alerts[0]["source_ip"] == "45.155.205.233"
        mock_post.assert_called_once()

    @patch("providers.siem.requests.post")
    def test_fetch_alerts_raises_on_non_200(self, mock_post):
        mock_response = MagicMock()
        mock_response.status_code = 401
        mock_response.text = "Unauthorized"
        mock_post.return_value = mock_response

        provider = WazuhProvider(base_url="https://fake-wazuh:9200", username="admin", password="wrong")
        with pytest.raises(WazuhConnectionError):
            provider.fetch_alerts()

    @patch("providers.siem.requests.post", side_effect=requests.ConnectionError("no route to host"))
    def test_fetch_alerts_raises_on_network_error(self, mock_post):
        provider = WazuhProvider(base_url="https://wazuh-test.invalid:9200")
        with pytest.raises(WazuhConnectionError):
            provider.fetch_alerts()

    @patch("providers.siem.requests.get")
    def test_test_connection_returns_true_on_200(self, mock_get):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_get.return_value = mock_response

        provider = WazuhProvider(base_url="https://fake-wazuh:9200")
        assert provider.test_connection() is True

    @patch("providers.siem.requests.get", side_effect=requests.ConnectionError("timeout"))
    def test_test_connection_returns_false_on_network_error(self, mock_get):
        provider = WazuhProvider(base_url="https://wazuh-test.invalid:9200")
        assert provider.test_connection() is False

    @patch("providers.siem.requests.post")
    def test_fetched_alerts_are_pipeline_compatible(self, mock_post):
        """Prova de integração: um alerta vindo do Wazuh (mapeado) tem de
        ser aceite pelo mesmo pipeline que processa os alertas do
        laboratório — normalize_alert() não pode rejeitar o formato."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"hits": {"hits": [SAMPLE_HIT]}}
        mock_post.return_value = mock_response

        from services.ingestion import normalize_alert

        provider = WazuhProvider(base_url="https://fake-wazuh:9200")
        alerts = provider.fetch_alerts()
        normalized = normalize_alert(alerts[0])
        assert normalized.alert_id == "wazuh-alert-abc123"


class TestAgentWithSiemProvider:
    """Prova que o agente consegue triar um alerta vindo de FORA do
    laboratório (data/alerts.json), desde que um SIEMProvider seja
    injetado. Isto é o que torna o WazuhProvider realmente utilizável, e
    não só um cliente HTTP isolado sem ligação ao pipeline."""

    @patch("providers.siem.requests.post")
    def test_agent_triages_alert_from_wazuh_provider(self, mock_post):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"hits": {"hits": [SAMPLE_HIT]}}
        mock_post.return_value = mock_response

        from agents.soc_agent import SOCTriageAgent
        from providers.mock import MockLLMProvider

        wazuh = WazuhProvider(base_url="https://fake-wazuh:9200")
        agent = SOCTriageAgent(llm_provider=MockLLMProvider(), siem_provider=wazuh)

        result = agent.run_triage("wazuh-alert-abc123")

        assert result.alert_id == "wazuh-alert-abc123"
        # o risk engine e a classificação correm sobre o alerta vindo do Wazuh, não do JSON local
        assert result.risk_score >= 0

    @patch("providers.siem.requests.post")
    def test_live_wazuh_triage_persists_alert_for_case_history(self, mock_post):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"hits": {"hits": [SAMPLE_HIT]}}
        mock_post.return_value = mock_response

        from agents.soc_agent import SOCTriageAgent
        from database.database import SessionLocal
        from database.models import Alert as AlertModel
        from providers.mock import MockLLMProvider

        wazuh = WazuhProvider(base_url="https://fake-wazuh:9200")
        with SessionLocal() as session:
            result = SOCTriageAgent(
                llm_provider=MockLLMProvider(),
                siem_provider=wazuh,
            ).run_triage("wazuh-alert-abc123", session=session)
            session.commit()

            persisted = session.query(AlertModel).filter_by(alert_id=result.alert_id).one()
            assert persisted.raw_payload == SAMPLE_HIT
            assert persisted.wazuh_rule_level == 5

    def test_agent_raises_for_unknown_alert_with_siem_provider(self):
        from agents.soc_agent import AlertNotFoundError, SOCTriageAgent
        from providers.mock import MockLLMProvider

        agent = SOCTriageAgent(llm_provider=MockLLMProvider(), siem_provider=MockSIEMProvider())
        with pytest.raises(AlertNotFoundError):
            agent.run_triage("ALERT-DOES-NOT-EXIST-ANYWHERE")

    def test_default_agent_without_siem_provider_still_uses_local_lab_data(self):
        """Garante que não parti o comportamento original: sem
        siem_provider, o agente continua a usar data/alerts.json."""
        from agents.soc_agent import SOCTriageAgent
        from providers.mock import MockLLMProvider

        agent = SOCTriageAgent(llm_provider=MockLLMProvider())
        result = agent.run_triage("ALERT-1001")
        assert result.alert_id == "ALERT-1001"



SAMPLE_RELATED_HIT = {
    "_id": "wazuh-related-001",
    "_source": {
        "timestamp": "2026-08-11T10:00:30.000Z",
        "rule": {"id": "5710", "description": "sshd: authentication failed", "level": 5, "groups": ["authentication_failed"]},
        "agent": {"name": "SRV-WEB01"},
        "data": {"srcip": "45.155.205.233", "srcuser": "root"},
    },
}


class TestWazuhRelatedEvents:
    def test_no_indicators_returns_empty_without_querying(self):
        provider = WazuhProvider(base_url="https://fake-wazuh:9200")
        alert = {"alert_id": "a1", "timestamp": "2026-08-11T10:00:00Z"}
        assert provider.fetch_related_events(alert) == []

    @patch("providers.siem.requests.post")
    def test_fetch_related_events_maps_hits(self, mock_post):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"hits": {"hits": [SAMPLE_RELATED_HIT]}}
        mock_post.return_value = mock_response

        provider = WazuhProvider(base_url="https://fake-wazuh:9200")
        alert = {"alert_id": "wazuh-alert-abc123", "timestamp": "2026-08-11T10:00:00Z",
                  "hostname": "SRV-WEB01", "username": "root", "source_ip": "45.155.205.233"}

        events = provider.fetch_related_events(alert)
        assert len(events) == 1
        assert events[0]["event_id"] == "wazuh-related-001"
        assert events[0]["hostname"] == "SRV-WEB01"
        assert events[0]["source_ip"] == "45.155.205.233"

    @patch("providers.siem.requests.post")
    def test_fetch_related_events_excludes_the_alert_itself(self, mock_post):
        self_hit = {**SAMPLE_RELATED_HIT, "_id": "wazuh-alert-abc123"}
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"hits": {"hits": [self_hit, SAMPLE_RELATED_HIT]}}
        mock_post.return_value = mock_response

        provider = WazuhProvider(base_url="https://fake-wazuh:9200")
        alert = {"alert_id": "wazuh-alert-abc123", "timestamp": "2026-08-11T10:00:00Z", "hostname": "SRV-WEB01"}
        events = provider.fetch_related_events(alert)
        assert all(e["event_id"] != "wazuh-alert-abc123" for e in events)

    @patch("providers.siem.requests.post", side_effect=requests.ConnectionError("no route"))
    def test_fetch_related_events_network_error_raises(self, mock_post):
        provider = WazuhProvider(base_url="https://wazuh-test.invalid:9200")
        alert = {"alert_id": "a1", "timestamp": "2026-08-11T10:00:00Z", "hostname": "X"}
        with pytest.raises(WazuhConnectionError):
            provider.fetch_related_events(alert)

    def test_missing_timestamp_does_not_crash(self):
        provider = WazuhProvider(base_url="https://fake-wazuh:9200")
        alert = {"alert_id": "a1", "hostname": "X"}
        # sem mock de requests -> vai falhar a rede, mas não deve rebentar a montagem da query antes disso
        with pytest.raises(WazuhConnectionError):
            provider.fetch_related_events(alert)


class TestAgentUsesWazuhRelatedEvents:
    @patch("providers.siem.requests.post")
    def test_agent_correlation_uses_wazuh_related_events(self, mock_post):
        alert_hit = {
            "_id": "wazuh-alert-abc123",
            "_source": {
                "timestamp": "2026-08-11T10:00:00.000Z",
                "full_log": "root login failed",
                "rule": {"id": "5710", "description": "sshd: authentication failed", "level": 10, "groups": ["authentication_failed"]},
                "agent": {"name": "SRV-WEB01"},
                "data": {"srcip": "45.155.205.233", "srcuser": "root"},
            },
        }

        def side_effect(url, json, **kwargs):
            resp = MagicMock()
            resp.status_code = 200
            if json.get("query", {}).get("match_all") is not None:
                resp.json.return_value = {"hits": {"hits": [alert_hit]}}
            else:
                resp.json.return_value = {"hits": {"hits": [SAMPLE_RELATED_HIT]}}
            return resp

        mock_post.side_effect = side_effect

        from agents.soc_agent import SOCTriageAgent
        from providers.mock import MockLLMProvider

        wazuh = WazuhProvider(base_url="https://fake-wazuh:9200")
        agent = SOCTriageAgent(llm_provider=MockLLMProvider(), siem_provider=wazuh)
        result = agent.run_triage("wazuh-alert-abc123")

        assert result.alert_id == "wazuh-alert-abc123"
        assert len(result.correlated_events) >= 1
        assert "wazuh-related-001" in result.correlated_events
