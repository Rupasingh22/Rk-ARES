"""Phase 10 Remediation, Risk Acceptance, Security Controls & Posture Dashboard endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.models import RiskAcceptanceRequest
from app.db.session import get_db
from app.services.posture import (
    assess_control,
    bootstrap_default_frameworks,
    create_remediation_task,
    create_risk_acceptance,
    decide_risk_acceptance,
    get_posture_dashboard,
    list_controls,
    list_remediation_tasks,
    list_risk_acceptances,
    update_remediation_status,
    verify_remediation_task,
)

remediation_router = APIRouter(prefix="/remediation", tags=["remediation"])
risk_acceptance_router = APIRouter(prefix="/risk-acceptance", tags=["risk-acceptance"])
controls_router = APIRouter(prefix="/controls", tags=["controls"])
posture_router = APIRouter(prefix="/posture", tags=["posture"])


class CreateTaskRequest(BaseModel):
    title: str = Field(min_length=2, max_length=200)
    description: str = Field(default="", max_length=2000)
    vulnerability_id: str | None = None
    asset_id: str | None = None
    incident_id: str | None = None
    assigned_to_email: str | None = None
    priority: str = Field(default="medium", max_length=24)
    due_date: datetime | None = None


class TaskStatusRequest(BaseModel):
    status: str = Field(min_length=1, max_length=32)
    note: str = Field(default="", max_length=255)


class VerifyTaskRequest(BaseModel):
    evidence: str = Field(min_length=3, max_length=2000)


class CreateAcceptanceRequest(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    business_justification: str = Field(min_length=5, max_length=2000)
    compensating_controls: str = Field(default="", max_length=2000)
    risk_owner_email: str = Field(min_length=3, max_length=255)
    asset_id: str | None = None
    vulnerability_id: str | None = None
    expires_days: int = Field(default=30, ge=1, le=365)


class DecideAcceptanceRequest(BaseModel):
    decision: str = Field(min_length=1, max_length=16)
    reason: str = Field(default="", max_length=1000)


class AssessControlRequest(BaseModel):
    status: str = Field(min_length=1, max_length=32)
    notes: str = Field(default="", max_length=2000)
    evidence_refs: list[str] = Field(default_factory=list, max_length=20)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return (dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).isoformat()


def _ser_acc(r: RiskAcceptanceRequest) -> dict[str, object]:
    return {
        "id": r.id,
        "acceptance_code": r.acceptance_code,
        "title": r.title,
        "business_justification": r.business_justification,
        "compensating_controls": r.compensating_controls,
        "risk_owner_email": r.risk_owner_email,
        "requested_by_email": r.requested_by_email,
        "approved_by_email": r.approved_by_email,
        "status": r.status,
        "decision_reason": r.decision_reason,
        "expires_at": _iso(r.expires_at),
        "created_at": _iso(r.created_at),
    }


# --- Remediation ---
@remediation_router.get("")
def get_tasks(
    status_filter: str | None = Query(default=None, alias="status"),
    ctx: AuthContext = Depends(require_permission("remediation:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    return list_remediation_tasks(db, tenant_id=ctx.tenant.id, status_filter=status_filter)


@remediation_router.post("", status_code=status.HTTP_201_CREATED)
def post_task(
    body: CreateTaskRequest,
    ctx: AuthContext = Depends(require_permission("remediation:write")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    t = create_remediation_task(db, tenant_id=ctx.tenant.id, actor_email=ctx.user.email, **body.model_dump())
    return {"id": t.id, "task_code": t.task_code, "title": t.title, "status": t.status, "priority": t.priority}


@remediation_router.post("/{task_id}/status")
def post_task_status(
    task_id: str,
    body: TaskStatusRequest,
    ctx: AuthContext = Depends(require_permission("remediation:write")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        t = update_remediation_status(
            db, tenant_id=ctx.tenant.id, task_id=task_id,
            new_status=body.status, note=body.note, actor_email=ctx.user.email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    if not t:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found")
    return {"id": t.id, "task_code": t.task_code, "status": t.status}


@remediation_router.post("/{task_id}/verify")
def post_verify_task(
    task_id: str,
    body: VerifyTaskRequest,
    ctx: AuthContext = Depends(require_permission("remediation:verify")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        t = verify_remediation_task(
            db, tenant_id=ctx.tenant.id, task_id=task_id,
            evidence=body.evidence, verifier_email=ctx.user.email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    if not t:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found")
    return {"id": t.id, "task_code": t.task_code, "status": t.status, "verified_by_email": t.verified_by_email}


# --- Risk Acceptance ---
@risk_acceptance_router.get("")
def get_acceptances(
    ctx: AuthContext = Depends(require_permission("risk_acceptance:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    return [_ser_acc(r) for r in list_risk_acceptances(db, tenant_id=ctx.tenant.id)]


@risk_acceptance_router.post("", status_code=status.HTTP_201_CREATED)
def post_acceptance(
    body: CreateAcceptanceRequest,
    ctx: AuthContext = Depends(require_permission("risk_acceptance:request")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    r = create_risk_acceptance(
        db,
        tenant_id=ctx.tenant.id,
        requester_user_id=ctx.user.id,
        requester_email=ctx.user.email,
        **body.model_dump(),
    )
    return _ser_acc(r)


@risk_acceptance_router.post("/{request_id}/decide")
def post_decide_acceptance(
    request_id: str,
    body: DecideAcceptanceRequest,
    ctx: AuthContext = Depends(require_permission("risk_acceptance:approve")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        r = decide_risk_acceptance(
            db,
            tenant_id=ctx.tenant.id,
            request_id=request_id,
            decision=body.decision,
            reason=body.reason,
            approver_user_id=ctx.user.id,
            approver_email=ctx.user.email,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    if not r:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Request not found")
    return _ser_acc(r)


# --- Security Controls ---
@controls_router.get("")
def get_controls(
    ctx: AuthContext = Depends(require_permission("controls:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    return list_controls(db, tenant_id=ctx.tenant.id)


@controls_router.post("/bootstrap")
def post_bootstrap_controls(
    ctx: AuthContext = Depends(require_permission("controls:manage")),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    return bootstrap_default_frameworks(db, tenant_id=ctx.tenant.id)


@controls_router.post("/{control_id}/assess")
def post_assess_control(
    control_id: str,
    body: AssessControlRequest,
    ctx: AuthContext = Depends(require_permission("controls:assess")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        c = assess_control(
            db,
            tenant_id=ctx.tenant.id,
            control_id=control_id,
            status=body.status,
            notes=body.notes,
            evidence_refs=body.evidence_refs,
            assessor_email=ctx.user.email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    if not c:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Control not found")
    return {"id": c.id, "control_ref": c.control_ref, "implementation_status": c.implementation_status}


# --- Posture Dashboard ---
@posture_router.get("")
def get_posture(
    ctx: AuthContext = Depends(require_permission("posture:read")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    return get_posture_dashboard(db, tenant_id=ctx.tenant.id)
