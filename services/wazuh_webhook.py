"""Authenticated, size-limited receiver for Wazuh custom integration alerts."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from sqlalchemy.exc import IntegrityError

from config import settings
from database.database import get_session, init_db
from database.models import Alert as AlertModel
from providers.siem import map_wazuh_alert_payload
from services.audit import log_action
from services.ingestion import NormalizationError, ingest_alert, normalize_alert

logger = logging.getLogger(__name__)
_replay_lock = threading.Lock()
_seen_signatures: dict[str, float] = {}
_WEBHOOK_PATH = "/webhook/wazuh"


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON numeric constant: {value}")


def _signature(secret: bytes, timestamp: str, nonce: str, body: bytes) -> str:
    message = timestamp.encode("ascii") + b"." + nonce.encode("ascii") + b"." + body
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def _is_loopback(host: str) -> bool:
    return host.lower() in {"localhost", "127.0.0.1", "::1"}


def _consume_signature(signature: str, now: float, skew_seconds: int) -> bool:
    with _replay_lock:
        expired = [key for key, expiry in _seen_signatures.items() if expiry < now]
        for key in expired:
            del _seen_signatures[key]
        if signature in _seen_signatures:
            return False
        _seen_signatures[signature] = now + skew_seconds
        return True


def create_handler(secret: str) -> type[BaseHTTPRequestHandler]:
    secret_bytes = secret.encode("utf-8")

    class WazuhWebhookHandler(BaseHTTPRequestHandler):
        server_version = "SOC-Triage-Webhook"

        def setup(self) -> None:
            super().setup()
            self.connection.settimeout(10)

        def log_message(self, _format: str, *_args: object) -> None:
            logger.info("Wazuh webhook HTTP request processed")

        def _respond(self, status: int, message: dict[str, str]) -> None:
            body = json.dumps(message).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            if urlsplit(self.path).path != _WEBHOOK_PATH:
                self._respond(404, {"error": "not found"})
                return

            content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if content_type != "application/json":
                logger.warning("Rejected Wazuh webhook with unsupported content type")
                self._respond(415, {"error": "application/json required"})
                return

            try:
                content_length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                logger.warning("Rejected Wazuh webhook without a valid content length")
                self._respond(411, {"error": "Content-Length required"})
                return
            if content_length <= 0 or content_length > settings.WEBHOOK_MAX_BODY_BYTES:
                logger.warning("Rejected Wazuh webhook outside the configured size limit")
                self._respond(413, {"error": "request body size is not allowed"})
                return

            timestamp = self.headers.get("X-Wazuh-Timestamp", "")
            nonce = self.headers.get("X-Wazuh-Nonce", "")
            supplied_signature = self.headers.get("X-Wazuh-Signature", "")
            if not re.fullmatch(r"[0-9a-f]{32}", nonce):
                logger.warning("Rejected Wazuh webhook with invalid nonce")
                self._respond(401, {"error": "invalid authentication"})
                return
            try:
                request_time = int(timestamp)
            except ValueError:
                logger.warning("Rejected Wazuh webhook with invalid timestamp")
                self._respond(401, {"error": "invalid authentication"})
                return
            now = time.time()
            if abs(now - request_time) > settings.WEBHOOK_MAX_CLOCK_SKEW_SECONDS:
                logger.warning("Rejected Wazuh webhook outside the allowed clock skew")
                self._respond(401, {"error": "invalid authentication"})
                return

            body = self.rfile.read(content_length)
            expected_signature = _signature(secret_bytes, timestamp, nonce, body)
            if not supplied_signature.startswith("sha256=") or not hmac.compare_digest(
                supplied_signature[7:], expected_signature
            ):
                logger.warning("Rejected Wazuh webhook with invalid authentication")
                self._respond(401, {"error": "invalid authentication"})
                return
            if not _consume_signature(expected_signature, now, settings.WEBHOOK_MAX_CLOCK_SKEW_SECONDS):
                logger.warning("Rejected replayed Wazuh webhook request")
                self._respond(409, {"error": "request replayed"})
                return

            try:
                payload = json.loads(body, parse_constant=_reject_json_constant)
                alert = normalize_alert(map_wazuh_alert_payload(payload))
            except (json.JSONDecodeError, ValueError, TypeError, NormalizationError) as exc:
                logger.warning("Rejected invalid Wazuh alert (%s)", type(exc).__name__)
                self._respond(400, {"error": "invalid Wazuh alert"})
                return

            try:
                with get_session() as session:
                    existing = session.query(AlertModel).filter_by(alert_id=alert.alert_id).one_or_none()
                    ingest_alert(session, alert.model_dump())
                    log_action(
                        session,
                        "WAZUH_WEBHOOK_DUPLICATE" if existing else "WAZUH_WEBHOOK_INGESTED",
                        alert_id=alert.alert_id,
                        tool="services.wazuh_webhook",
                        result="duplicate" if existing else "accepted",
                    )
            except IntegrityError:
                try:
                    with get_session() as session:
                        existing = session.query(AlertModel).filter_by(alert_id=alert.alert_id).one_or_none()
                        if existing is not None:
                            log_action(
                                session,
                                "WAZUH_WEBHOOK_DUPLICATE",
                                alert_id=alert.alert_id,
                                tool="services.wazuh_webhook",
                                result="duplicate",
                            )
                except Exception as exc:
                    logger.error("Wazuh webhook duplicate check failed (%s)", type(exc).__name__)
                    self._respond(503, {"error": "alert could not be persisted"})
                    return
                if existing is None:
                    logger.error("Wazuh webhook insert violated a database constraint")
                    self._respond(503, {"error": "alert could not be persisted"})
                    return
            except Exception as exc:
                logger.error("Wazuh webhook persistence failed (%s)", type(exc).__name__)
                self._respond(503, {"error": "alert could not be persisted"})
                return

            status = 200 if existing else 202
            self._respond(
                status,
                {"status": "duplicate" if existing else "accepted", "alert_id": alert.alert_id},
            )

    return WazuhWebhookHandler


def create_server() -> ThreadingHTTPServer:
    secret = settings.WAZUH_WEBHOOK_SECRET
    if not secret or len(secret.encode("utf-8")) < 32:
        raise RuntimeError("WAZUH_WEBHOOK_SECRET must contain at least 32 bytes")
    if settings.WEBHOOK_MAX_BODY_BYTES < 1 or settings.WEBHOOK_MAX_CLOCK_SKEW_SECONDS < 1:
        raise RuntimeError("Webhook body and clock-skew limits must be positive")
    if bool(settings.WEBHOOK_TLS_CERT) != bool(settings.WEBHOOK_TLS_KEY):
        raise RuntimeError("WEBHOOK_TLS_CERT and WEBHOOK_TLS_KEY must be configured together")
    if not _is_loopback(settings.WEBHOOK_BIND_HOST) and not settings.WEBHOOK_TLS_CERT:
        raise RuntimeError("TLS certificate and key are required when the webhook binds to a non-loopback host")

    init_db()
    server = ThreadingHTTPServer(
        (settings.WEBHOOK_BIND_HOST, settings.WEBHOOK_PORT),
        create_handler(secret),
    )
    if settings.WEBHOOK_TLS_CERT and settings.WEBHOOK_TLS_KEY:
        import ssl

        tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_context.load_cert_chain(settings.WEBHOOK_TLS_CERT, settings.WEBHOOK_TLS_KEY)
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)
    return server
