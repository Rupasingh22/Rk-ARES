"""Phase 6 AI-assisted threat analysis API endpoints (advisory only)."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import AuthContext, require_permission
from app.core.rate_limit import ai_rate_limiter
from app.db.models import AIAnalysis
from app.db.session import get_db
from app.services.ai_analysis import (
    analyze_alert_with_ai,
    get_ai_provider_status,
    list_ai_analyses,
    review_ai_analysis,
)
from app.services.alerts import get_alert_detail
from app.services.audit import record_audit_event

router = APIRouter(prefix="/ai/analysis", tags=["ai-analysis"])


class AIProviderStatusResponse(BaseModel):
    configured: bool
    provider: str
    model: str | None
    message: str


class AIAnalysisResponse(BaseModel):
    id: str
    alert_id: str
    alert_code: str | None
    alert_title: str | None
    status: str
    provider: str
    model: str
    threat_summary: str
    threat_category: str
    risk_assessment: str
    confidence_score: int | None
    evidence: list[str]
    potential_attack_techniques: list[str]
    missing_evidence: list[str]
    recommended_investigation_steps: list[str]
    recommended_remediation_actions: list[str]
    uncertainties: list[str]
    raw_error: str
    review_status: str
    redaction_count: int
    requested_by_email: str | None
    created_at: str


class ReviewAnalysisRequest(BaseModel):
    decision: str = Field(pattern=r"^(approved|rejected)$")


def _to_response(row: AIAnalysis) -> AIAnalysisResponse:
    return AIAnalysisResponse(
        id=row.id,
        alert_id=row.alert_id,
        alert_code=row.alert.alert_code if row.alert else None,
        alert_title=row.alert.title if row.alert else None,
        status=row.status,
        provider=row.provider,
        model=row.model,
        threat_summary=row.threat_summary,
        threat_category=row.threat_category,
        risk_assessment=row.risk_assessment,
        confidence_score=row.confidence_score,
        evidence=row.evidence or [],
        potential_attack_techniques=row.potential_attack_techniques or [],
        missing_evidence=row.missing_evidence or [],
        recommended_investigation_steps=row.recommended_investigation_steps or [],
        recommended_remediation_actions=row.recommended_remediation_actions or [],
        uncertainties=row.uncertainties or [],
        raw_error=row.raw_error,
        review_status=row.review_status,
        redaction_count=row.redaction_count,
        requested_by_email=row.requested_by_email,
        created_at=row.created_at.isoformat(),
    )


@router.get("/status", response_model=AIProviderStatusResponse, summary="Check AI provider configuration status")
def provider_status(
    _ctx: AuthContext = Depends(require_permission("alerts:read")),
) -> AIProviderStatusResponse:
    return AIProviderStatusResponse(**get_ai_provider_status())


@router.get("", response_model=list[AIAnalysisResponse], summary="List saved AI threat analyses for the tenant")
def get_analyses(
    alert_ref: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=30, ge=1, le=100),
    ctx: AuthContext = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> list[AIAnalysisResponse]:
    alert_id: str | None = None
    if alert_ref:
        alert = get_alert_detail(db, tenant_id=ctx.tenant.id, alert_ref=alert_ref)
        if alert is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
        alert_id = alert.id
    rows = list_ai_analyses(db, tenant_id=ctx.tenant.id, alert_id=alert_id, limit=limit)
    return [_to_response(r) for r in rows]


@router.post("/alerts/{alert_ref}", response_model=AIAnalysisResponse, summary="Request AI-assisted analysis for an alert (advisory only)")
def run_analysis(
    alert_ref: str,
    ctx: AuthContext = Depends(require_permission("assistant:use")),
    db: Session = Depends(get_db),
) -> AIAnalysisResponse:
    limit_key = f"ai:{ctx.tenant.id}:{ctx.user.id}"
    if ai_rate_limiter.is_limited(limit_key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="AI analysis rate limit exceeded. Please wait before submitting another request.",
        )

    alert = get_alert_detail(db, tenant_id=ctx.tenant.id, alert_ref=alert_ref)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    ai_rate_limiter.record_failure(limit_key)
    record = analyze_alert_with_ai(
        db,
        alert=alert,
        requested_by_user_id=ctx.user.id,
        requested_by_email=ctx.user.email,
    )
    record_audit_event(
        db,
        action="ai_analysis.requested",
        outcome="success" if record.status == "completed" else record.status,
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="alert",
        target_id=alert.alert_code,
        detail=f"provider={record.provider} status={record.status} redactions={record.redaction_count}",
    )
    # Reload alert ref for response serialization
    record.alert = alert
    return _to_response(record)


@router.post("/{analysis_id}/review", response_model=AIAnalysisResponse, summary="Approve or reject AI analysis recommendations")
def review_analysis(
    analysis_id: str,
    payload: ReviewAnalysisRequest,
    ctx: AuthContext = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> AIAnalysisResponse:
    record = db.scalar(
        select(AIAnalysis)
        .options(joinedload(AIAnalysis.alert))
        .where(
            AIAnalysis.tenant_id == ctx.tenant.id,
            AIAnalysis.id == analysis_id,
        )
    )
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="AI analysis not found")
    updated = review_ai_analysis(
        db,
        analysis=record,
        decision=payload.decision,
        reviewer_user_id=ctx.user.id,
    )
    record_audit_event(
        db,
        action=f"ai_analysis.{updated.review_status}",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="ai_analysis",
        target_id=updated.id,
        detail=f"Human analyst marked analysis as {updated.review_status}",
    )
    return _to_response(updated)
