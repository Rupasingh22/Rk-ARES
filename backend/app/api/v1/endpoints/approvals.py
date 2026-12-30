"""Phase 7 Human Approval Center API endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.models import ApprovalRequest, PlaybookExecution
from app.db.session import get_db
from app.services.approvals import (
    create_approval_request,
    decide_approval_request,
    get_approval_request,
    list_approval_requests,
)
from app.services.audit import record_audit_event
from app.services.playbooks import resume_execution_after_approval

router = APIRouter(prefix="/approvals", tags=["approvals"])


class CreateApprovalBody(BaseModel):
    action_type: str = Field(min_length=2, max_length=64)
    target_type: str = Field(default="entity", max_length=40)
    target_id: str = Field(min_length=1, max_length=160)
    parameters: dict[str, object] = Field(default_factory=dict)
    reason: str = Field(min_length=3, max_length=1000)
    risk_level: str = Field(default="high")
    assigned_approver_user_id: str | None = None
    ttl_hours: int | None = Field(default=None, ge=1, le=168)
    require_separation_of_duties: bool = True


class DecideApprovalBody(BaseModel):
    comment: str = Field(default="", max_length=500)


class ApprovalResponse(BaseModel):
    id: str
    approval_code: str
    action_type: str
    target_type: str
    target_id: str
    parameters: dict[str, object]
    reason: str
    risk_level: str
    status: str
    requested_by_user_id: str
    requested_by_email: str
    assigned_approver_email: str | None
    decided_by_email: str | None
    decision_comment: str
    require_separation_of_duties: bool
    execution_id: str | None
    expires_at: str
    decided_at: str | None
    created_at: str
    history: list[dict[str, object]]


def _to_response(req: ApprovalRequest) -> ApprovalResponse:
    return ApprovalResponse(
        id=req.id,
        approval_code=req.approval_code,
        action_type=req.action_type,
        target_type=req.target_type,
        target_id=req.target_id,
        parameters=req.parameters or {},
        reason=req.reason,
        risk_level=req.risk_level,
        status=req.status,
        requested_by_user_id=req.requested_by_user_id,
        requested_by_email=req.requested_by_email,
        assigned_approver_email=req.assigned_approver_email,
        decided_by_email=req.decided_by_email,
        decision_comment=req.decision_comment,
        require_separation_of_duties=req.require_separation_of_duties,
        execution_id=req.execution_id,
        expires_at=req.expires_at.isoformat(),
        decided_at=req.decided_at.isoformat() if req.decided_at else None,
        created_at=req.created_at.isoformat(),
        history=[
            {
                "id": h.id,
                "action": h.action,
                "actor_email": h.actor_email,
                "from_status": h.from_status,
                "to_status": h.to_status,
                "comment": h.comment,
                "created_at": h.created_at.isoformat(),
            }
            for h in sorted(req.history or [], key=lambda x: x.created_at, reverse=True)
        ],
    )


@router.get("", response_model=list[ApprovalResponse], summary="List tenant approval requests")
def list_all(
    status_filter: str | None = Query(default=None, alias="status", max_length=32),
    limit: int = Query(default=50, ge=1, le=200),
    ctx: AuthContext = Depends(require_permission("approvals:read")),
    db: Session = Depends(get_db),
) -> list[ApprovalResponse]:
    rows = list_approval_requests(db, tenant_id=ctx.tenant.id, status=status_filter, limit=limit)
    return [_to_response(r) for r in rows]


@router.post("", response_model=ApprovalResponse, status_code=status.HTTP_201_CREATED, summary="Create an approval request")
def create_req(
    payload: CreateApprovalBody,
    ctx: AuthContext = Depends(require_permission("approvals:read")),
    db: Session = Depends(get_db),
) -> ApprovalResponse:
    try:
        req = create_approval_request(
            db,
            tenant_id=ctx.tenant.id,
            action_type=payload.action_type,
            target_type=payload.target_type,
            target_id=payload.target_id,
            parameters=payload.parameters,
            reason=payload.reason,
            risk_level=payload.risk_level,
            requested_by_user_id=ctx.user.id,
            requested_by_email=ctx.user.email,
            assigned_approver_user_id=payload.assigned_approver_user_id,
            ttl_hours=payload.ttl_hours,
            require_separation_of_duties=payload.require_separation_of_duties,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    record_audit_event(
        db,
        action="approval.requested",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="approval_request",
        target_id=req.approval_code,
        detail=f"action={req.action_type} target={req.target_id}",
    )
    loaded = get_approval_request(db, tenant_id=ctx.tenant.id, approval_ref=req.id)
    assert loaded is not None
    return _to_response(loaded)


@router.get("/{approval_ref}", response_model=ApprovalResponse, summary="Get approval request detail")
def get_one(
    approval_ref: str,
    ctx: AuthContext = Depends(require_permission("approvals:read")),
    db: Session = Depends(get_db),
) -> ApprovalResponse:
    req = get_approval_request(db, tenant_id=ctx.tenant.id, approval_ref=approval_ref)
    if req is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found")
    return _to_response(req)


@router.post("/{approval_ref}/approve", response_model=ApprovalResponse, summary="Approve a pending request")
def approve(
    approval_ref: str,
    payload: DecideApprovalBody,
    ctx: AuthContext = Depends(require_permission("approvals:approve")),
    db: Session = Depends(get_db),
) -> ApprovalResponse:
    req = get_approval_request(db, tenant_id=ctx.tenant.id, approval_ref=approval_ref)
    if req is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found")
    ok, err = decide_approval_request(
        db,
        req=req,
        decision="approved",
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        comment=payload.comment,
    )
    if not ok:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err)
    record_audit_event(
        db,
        action="approval.approved",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="approval_request",
        target_id=req.approval_code,
        detail=f"Approved {req.action_type}",
    )
    # Resume paused playbook execution if linked
    if req.execution_id:
        exec_row = db.scalar(
            select(PlaybookExecution).where(
                PlaybookExecution.tenant_id == ctx.tenant.id,
                PlaybookExecution.id == req.execution_id,
                PlaybookExecution.status == "awaiting_approval",
            )
        )
        if exec_row is not None:
            resume_execution_after_approval(
                db,
                execution=exec_row,
                approval_request_id=req.id,
                actor_user_id=ctx.user.id,
                actor_email=ctx.user.email,
            )
    loaded = get_approval_request(db, tenant_id=ctx.tenant.id, approval_ref=req.id)
    assert loaded is not None
    return _to_response(loaded)


@router.post("/{approval_ref}/reject", response_model=ApprovalResponse, summary="Reject a pending request")
def reject(
    approval_ref: str,
    payload: DecideApprovalBody,
    ctx: AuthContext = Depends(require_permission("approvals:reject")),
    db: Session = Depends(get_db),
) -> ApprovalResponse:
    req = get_approval_request(db, tenant_id=ctx.tenant.id, approval_ref=approval_ref)
    if req is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found")
    ok, err = decide_approval_request(
        db,
        req=req,
        decision="rejected",
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        comment=payload.comment,
    )
    if not ok:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err)
    record_audit_event(
        db,
        action="approval.rejected",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="approval_request",
        target_id=req.approval_code,
        detail=f"Rejected {req.action_type}: {payload.comment[:120]}",
    )
    loaded = get_approval_request(db, tenant_id=ctx.tenant.id, approval_ref=req.id)
    assert loaded is not None
    return _to_response(loaded)
