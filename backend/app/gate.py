"""Isolated authorization gate (``uvicorn app.gate:app`` on port 8001).

This service is deliberately independent from the public API: it has no CSRF,
no cookies, no client-facing auth, and only a read-only database role.
"""

from __future__ import annotations

import hmac
from collections.abc import Iterator
from typing import Annotated

from fastapi import Depends, FastAPI, Header
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from app.config import settings
from app.database import gate_engine, reset_tenant_context, set_tenant_context
from app.errors import AuthenticationError, install_error_handlers
from app.logging import configure_logging, get_logger
from app.schemas.gate import GateAuthorizeRequest, GateAuthorizeResponse
from app.services.gate_authorization import authorize_job

configure_logging()
logger = get_logger(__name__)

GateSessionLocal = sessionmaker(bind=gate_engine, autoflush=False, expire_on_commit=False, class_=Session)

app = FastAPI(title="SentinelX Authorization Gate", version="1.0.0", docs_url=None, redoc_url=None)
install_error_handlers(app)


def gate_session() -> Iterator[Session]:
    with GateSessionLocal() as session:
        yield session


def require_service_token(
    x_scanner_service_token: Annotated[str | None, Header(alias="X-Scanner-Service-Token")] = None,
) -> None:
    if not x_scanner_service_token or not hmac.compare_digest(
        x_scanner_service_token, settings.scanner_service_token
    ):
        raise AuthenticationError("Invalid scanner service credential", code="INVALID_SERVICE_TOKEN")


@app.get("/health")
def health() -> dict[str, object]:
    try:
        with gate_engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        database = True
    except Exception:
        database = False
    return {"status": "ok" if database else "degraded", "database": database}


@app.post("/internal/authorize")
def authorize(
    payload: GateAuthorizeRequest,
    session: Annotated[Session, Depends(gate_session)],
    _service: Annotated[None, Depends(require_service_token)],
) -> dict[str, object]:
    tokens = set_tenant_context(payload.organization_id, is_admin=False)
    try:
        result = authorize_job(session, payload)
    finally:
        reset_tenant_context(tokens)
    return GateAuthorizeResponse.model_validate(result).model_dump(mode="json")
