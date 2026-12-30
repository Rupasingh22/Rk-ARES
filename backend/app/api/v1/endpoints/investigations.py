"""Phase 9 Autonomous Investigation Engine & Recommendation Review endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.models import (
    AIInvestigation,
    AIInvestigationEvidence,
    AIInvestigationFinding,
    AIInvestigationStep,
    AIRecommendation,
)
from app.db.session import get_db
from app.services.audit import record_audit_event
from app.services.investigations import (
    annotate_evidence,
    cancel_investigation,
    create_investigation,
    get_investigation_detail,
    list_investigations,
    review_recommendation,
    run_investigation,
)

router = APIRouter(prefix="/investigations", tags=["investigations"])


class CreateInvestigationRequest(BaseModel):
    title: str = Field(default="", max_length=200)
    source_type: str = Field(min_length=1, max_length=32)
    source_id: str = Field(min_length=1, max_length=120)
    idempotency_key: str | None = Field(default=None, max_length=128)
    auto_run: bool = Field(default=True)


class ReviewRecommendationRequest(BaseModel):
    status: str = Field(min_length=1, max_length=24)
    comment: str = Field(default="", max_length=1000)


class AnnotateEvidenceRequest(BaseModel):
    annotation: str = Field(max_length=2000)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return (dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).isoformat()


def _ser_inv(i: AIInvestigation) -> dict[str, object]:
    return {
        "id": i.id,
        "investigation_code": i.investigation_code,
        "title": i.title,
        "source_type": i.source_type,
        "source_id": i.source_id,
        "status": i.status,
        "summary": i.summary,
        "root_cause_payload": i.root_cause_payload,
        "attack_techniques": i.attack_techniques,
        "confidence_level": i.confidence_level,
        "provider_used": i.provider_used,
        "error_message": i.error_message,
        "retry_count": i.retry_count,
        "assigned_to_email": i.assigned_to_email,
        "created_by_email": i.created_by_email,
        "started_at": _iso(i.started_at),
        "completed_at": _iso(i.completed_at),
        "created_at": _iso(i.created_at),
        "updated_at": _iso(i.updated_at),
    }


def _ser_step(s: AIInvestigationStep) -> dict[str, object]:
    return {
        "id": s.id,
        "step_index": s.step_index,
        "step_name": s.step_name,
        "status": s.status,
        "detail": s.detail,
        "output_summary": s.output_summary,
        "completed_at": _iso(s.completed_at),
    }


def _ser_ev(e: AIInvestigationEvidence) -> dict[str, object]:
    return {
        "id": e.id,
        "evidence_type": e.evidence_type,
        "source_id": e.source_id,
        "source_label": e.source_label,
        "summary": e.summary,
        "relevance_score": e.relevance_score,
        "analyst_annotation": e.analyst_annotation,
        "collected_at": _iso(e.collected_at),
    }


def _ser_finding(f: AIInvestigationFinding) -> dict[str, object]:
    return {
        "id": f.id,
        "classification": f.classification,
        "title": f.title,
        "statement": f.statement,
        "supporting_evidence_ids": f.supporting_evidence_ids,
        "confidence": f.confidence,
        "is_ai_generated": f.is_ai_generated,
        "created_at": _iso(f.created_at),
    }


def _ser_rec(r: AIRecommendation) -> dict[str, object]:
    return {
        "id": r.id,
        "category": r.category,
        "description": r.description,
        "reasoning_summary": r.reasoning_summary,
        "supporting_evidence_ids": r.supporting_evidence_ids,
        "risk_level": r.risk_level,
        "confidence": r.confidence,
        "requires_human_approval": r.requires_human_approval,
        "review_status": r.review_status,
        "reviewer_email": r.reviewer_email,
        "reviewed_at": _iso(r.reviewed_at),
        "created_at": _iso(r.created_at),
    }


@router.get("")
def get_investigations(
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=100),
    ctx: AuthContext = Depends(require_permission("investigations:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    return [
        _ser_inv(i)
        for i in list_investigations(db, tenant_id=ctx.tenant.id, status_filter=status_filter, limit=limit)
    ]


@router.post("", status_code=status.HTTP_201_CREATED)
def post_investigation(
    body: CreateInvestigationRequest,
    ctx: AuthContext = Depends(require_permission("investigations:execute")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        inv = create_investigation(
            db,
            tenant_id=ctx.tenant.id,
            title=body.title,
            source_type=body.source_type,
            source_id=body.source_id,
            actor_user_id=ctx.user.id,
            actor_email=ctx.user.email,
            idempotency_key=body.idempotency_key,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    if body.auto_run and inv.status == "queued":
        run_investigation(db, tenant_id=ctx.tenant.id, investigation_id=inv.id)
        db.refresh(inv)
    record_audit_event(
        db,
        action="ai_investigation.created",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="ai_investigation",
        target_id=inv.id,
        detail=f"Created investigation {inv.investigation_code} ({inv.source_type}:{inv.source_id})",
    )
    return _ser_inv(inv)


@router.get("/{investigation_id}")
def investigation_detail(
    investigation_id: str,
    ctx: AuthContext = Depends(require_permission("investigations:read")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    detail = get_investigation_detail(db, tenant_id=ctx.tenant.id, investigation_id=investigation_id)
    if not detail:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    return {
        "investigation": _ser_inv(detail["investigation"]),  # type: ignore[arg-type]
        "steps": [_ser_step(s) for s in detail["steps"]],  # type: ignore[attr-defined]
        "evidence": [_ser_ev(e) for e in detail["evidence"]],  # type: ignore[attr-defined]
        "findings": [_ser_finding(f) for f in detail["findings"]],  # type: ignore[attr-defined]
        "recommendations": [_ser_rec(r) for r in detail["recommendations"]],  # type: ignore[attr-defined]
    }


@router.post("/{investigation_id}/run")
def execute_investigation(
    investigation_id: str,
    ctx: AuthContext = Depends(require_permission("investigations:execute")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    inv = run_investigation(db, tenant_id=ctx.tenant.id, investigation_id=investigation_id)
    if not inv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    return _ser_inv(inv)


@router.post("/{investigation_id}/cancel")
def post_cancel_investigation(
    investigation_id: str,
    ctx: AuthContext = Depends(require_permission("investigations:cancel")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    inv = cancel_investigation(db, tenant_id=ctx.tenant.id, investigation_id=investigation_id)
    if not inv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    record_audit_event(
        db,
        action="ai_investigation.cancelled",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="ai_investigation",
        target_id=inv.id,
    )
    return _ser_inv(inv)


@router.post("/recommendations/{recommendation_id}/review")
def post_review_recommendation(
    recommendation_id: str,
    body: ReviewRecommendationRequest,
    ctx: AuthContext = Depends(require_permission("investigations:review")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        rec = review_recommendation(
            db,
            tenant_id=ctx.tenant.id,
            recommendation_id=recommendation_id,
            new_status=body.status,
            comment=body.comment,
            reviewer_user_id=ctx.user.id,
            reviewer_email=ctx.user.email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recommendation not found")
    record_audit_event(
        db,
        action="ai_recommendation.reviewed",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="ai_recommendation",
        target_id=rec.id,
        detail=f"Reviewed as {rec.review_status}",
    )
    return _ser_rec(rec)


@router.put("/evidence/{evidence_id}/annotate")
def put_annotate_evidence(
    evidence_id: str,
    body: AnnotateEvidenceRequest,
    ctx: AuthContext = Depends(require_permission("investigations:review")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    ev = annotate_evidence(
        db, tenant_id=ctx.tenant.id, evidence_id=evidence_id, annotation=body.annotation
    )
    if not ev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence not found")
    return _ser_ev(ev)
