"""FastAPI application exposing the synthetic SOC triage demonstration."""

from __future__ import annotations

import hmac
import json
import logging
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from agents.schemas import (
    Classification,
    Confidence,
    MitreTechnique,
    Severity,
    TriageResult,
)
from agents.soc_agent import AlertNotFoundError, SOCTriageAgent
from api.schemas import AlertSummary, HealthResponse, TriageResponse
from config import settings
from database.database import get_session, init_db
from database.models import Alert as AlertModel, Case
from providers.mock import MockLLMProvider
from providers.siem import map_wazuh_alert_payload
from services.alert_loader import (
    get_alert,
    get_ingested_alert,
    load_alerts,
    load_ingested_alerts,
)
from services.audit import log_action
from services.ingestion import NormalizationError, ingest_alert, normalize_alert
from services.wazuh_webhook import (
    _consume_signature,
    _reject_json_constant,
    _signature,
)

logger = logging.getLogger(__name__)
FRONTEND_DIR = Path(__file__).resolve().parents[1] / "frontend"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="AI SOC N1 Triage API",
    description=(
        "API de demonstração para consultar alertas sintéticos e Wazuh, e "
        "executar triagem SOC N1. A análise é assistiva e não executa remediação."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.API_CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)


def _case_to_result(case: Case) -> TriageResult:
    """Rebuild the API result so repeat requests do not create duplicate cases."""
    return TriageResult(
        alert_id=case.alert_id,
        classification=Classification(case.classification),
        severity=Severity(case.severity),
        risk_score=case.risk_score,
        confidence=Confidence(case.confidence),
        summary=case.summary or "",
        evidence=case.evidence or [],
        correlated_events=case.correlated_events or [],
        mitre_attack=[MitreTechnique(**item) for item in (case.mitre_attack or [])],
        recommended_actions=case.recommendations or [],
        escalate_to_n2=case.escalation_reason is not None,
        escalation_reason=case.escalation_reason,
        missing_information=case.missing_information or [],
    )


def _result_for_alert(alert_id: str, session: Session) -> TriageResult:
    previous = (
        session.query(Case)
        .filter_by(alert_id=alert_id)
        .order_by(Case.id.desc())
        .first()
    )
    if previous is not None:
        return _case_to_result(previous)

    try:
        # The public demo API always uses the offline provider. This prevents
        # public requests from consuming a configured third-party API key.
        return SOCTriageAgent(llm_provider=MockLLMProvider()).run_triage(
            alert_id, session=session
        )
    except AlertNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Alert not found") from exc


@app.get("/health", response_model=HealthResponse, tags=["system"])
def health() -> HealthResponse:
    return HealthResponse(status="ok", service="ai-soc-n1-triage-api")


@app.get("/api/v1/alerts", response_model=list[AlertSummary], tags=["alerts"])
def list_alerts() -> list[dict]:
    """List bundled demo alerts and recent Wazuh alerts without raw payloads."""
    return load_ingested_alerts() + load_alerts()


@app.get("/api/v1/alerts/{alert_id}", response_model=AlertSummary, tags=["alerts"])
def alert_detail(alert_id: str) -> dict:
    alert = get_alert(alert_id)
    if alert is None:
        alert = get_ingested_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@app.post(
    "/api/v1/alerts/{alert_id}/triage",
    response_model=TriageResponse,
    tags=["triage"],
)
def triage_alert(alert_id: str) -> TriageResult:
    """Run deterministic triage for a demo alert or an ingested Wazuh alert."""
    if get_alert(alert_id) is None and get_ingested_alert(alert_id) is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    try:
        with get_session() as session:
            return _result_for_alert(alert_id, session)
    except HTTPException:
        raise
    except Exception as exc:  # Keep internal errors out of the public response.
        logger.exception("Triage request failed for demo alert %s", alert_id)
        raise HTTPException(status_code=500, detail="Triage could not be completed") from exc


@app.post("/api/v1/ingest/wazuh", tags=["ingestion"])
async def ingest_wazuh_alert(request: Request) -> dict[str, str]:
    """Accept authenticated Wazuh Manager events; never returns stored payloads."""
    secret = settings.WAZUH_WEBHOOK_SECRET
    if not secret or len(secret.encode("utf-8")) < 32:
        raise HTTPException(status_code=503, detail="Wazuh ingestion is not configured")

    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        raise HTTPException(status_code=415, detail="application/json required")

    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) <= 0:
                raise ValueError
        except ValueError as exc:
            raise HTTPException(status_code=411, detail="Content-Length required") from exc
        if int(content_length) > settings.WEBHOOK_MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="request body size is not allowed")

    body_parts: list[bytes] = []
    total_bytes = 0
    async for chunk in request.stream():
        total_bytes += len(chunk)
        if total_bytes > settings.WEBHOOK_MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="request body size is not allowed")
        body_parts.append(chunk)
    body = b"".join(body_parts)
    if not body:
        raise HTTPException(status_code=400, detail="invalid Wazuh alert")

    timestamp = request.headers.get("x-wazuh-timestamp", "")
    nonce = request.headers.get("x-wazuh-nonce", "")
    supplied = request.headers.get("x-wazuh-signature", "")
    if not re.fullmatch(r"[0-9a-f]{32}", nonce):
        raise HTTPException(status_code=401, detail="invalid authentication")
    try:
        request_time = int(timestamp)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="invalid authentication") from exc
    now = time.time()
    if abs(now - request_time) > settings.WEBHOOK_MAX_CLOCK_SKEW_SECONDS:
        raise HTTPException(status_code=401, detail="invalid authentication")
    signature = _signature(secret.encode("utf-8"), timestamp, nonce, body)
    if not supplied.startswith("sha256=") or not hmac.compare_digest(supplied[7:], signature):
        raise HTTPException(status_code=401, detail="invalid authentication")
    if not _consume_signature(signature, now, settings.WEBHOOK_MAX_CLOCK_SKEW_SECONDS):
        raise HTTPException(status_code=409, detail="request replayed")

    try:
        payload = json.loads(body, parse_constant=_reject_json_constant)
        alert = normalize_alert(map_wazuh_alert_payload(payload))
    except (json.JSONDecodeError, ValueError, TypeError, NormalizationError) as exc:
        logger.warning("Rejected invalid Wazuh alert (%s)", type(exc).__name__)
        raise HTTPException(status_code=400, detail="invalid Wazuh alert") from exc

    try:
        with get_session() as session:
            existing = session.query(AlertModel).filter_by(alert_id=alert.alert_id).one_or_none()
            ingest_alert(session, alert.model_dump())
            log_action(
                session,
                "WAZUH_WEBHOOK_DUPLICATE" if existing else "WAZUH_WEBHOOK_INGESTED",
                alert_id=alert.alert_id,
                tool="api.main",
                result="duplicate" if existing else "accepted",
            )
    except IntegrityError:
        # A concurrent delivery may win the unique alert_id constraint.
        with get_session() as session:
            existing = session.query(AlertModel).filter_by(alert_id=alert.alert_id).one_or_none()
            if existing is None:
                raise HTTPException(status_code=503, detail="alert could not be persisted")
            log_action(session, "WAZUH_WEBHOOK_DUPLICATE", alert_id=alert.alert_id,
                       tool="api.main", result="duplicate")
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Wazuh API ingestion failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail="alert could not be persisted") from exc

    duplicate = existing is not None
    return {"status": "duplicate" if duplicate else "accepted", "alert_id": alert.alert_id}


# Serve the static UI from the same origin as the API, so one backend process
# (or container) starts both parts of the demonstration.
app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
