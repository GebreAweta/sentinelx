"""AI advisory endpoints (AI logic is owned by app.ai)."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.deps import AuthDep, SessionDep
from app.schemas.ai import AIAnalyzeRequest, AIRemediationRequest
from app.services.ai import AIService

router = APIRouter(prefix="/ai", tags=["ai"])


@router.post("/analyze")
def analyze(payload: AIAnalyzeRequest, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": AIService(session, ctx).analyze(payload).model_dump(mode="json")}


@router.post("/remediation")
def remediation(payload: AIRemediationRequest, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": AIService(session, ctx).remediate(payload).model_dump(mode="json")}
