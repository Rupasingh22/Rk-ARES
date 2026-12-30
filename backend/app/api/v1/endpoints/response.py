"""Phase 7 Controlled Response Operations API endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.core.rate_limit import soar_rate_limiter
from app.db.models import ResponseAction
from app.db.session import get_db
from app.services.audit import record_audit_event
from app.services.response import (
    execute_response_action,
    get_response_summary,
    list_response_actions,
)

router = APIRouter(prefix="/response", tags=["response"])


class ExecuteActionBody(BaseModel):
    action_type: str = Field(min_length=2, max_length=64)
    target_type: str = Field(default="entity", max_length=40)
    target_id: str = Field(default="", max_length=160)
    parameters: dict[str, object] = Field(default_factory=dict)
    dry_run: bool = False
    approval_request_id: str | None = None
    idempotency_key: str | None = Field(default=None, max_length=128)


class ResponseActionItem(BaseModel):
    id: str
    action_code: str
    action_type: str
    target_type: str
    target_id: str
    status: str
    dry_run: bool
    provider: str
    approval_request_id: str | None
    execution_id: str | None
    result: dict[str, object]
    error_message: str
    requested_by_email: str | None
    executed_at: str | None
    created_at: str
    logs: list[dict[str, object]]


class ResponseSummaryResponse(BaseModel):
    total_actions: int
    completed: int
    pending_approval: int
    failed: int
    dry_run: int
    unavailable: int
    external_provider: str
    external_provider_configured: bool
    registered_actions: list[dict[str, object]]


def _to_item(a: ResponseAction) -> ResponseActionItem:
    return ResponseActionItem(
        id=a.id,
        action_code=a.action_code,
        action_type=a.action_type,
        target_type=a.target_type,
        target_id=a.target_id,
        status=a.status,
        dry_run=a.dry_run,
        provider=a.provider,
        approval_request_id=a.approval_request_id,
        execution_id=a.execution_id,
        result=a.result or {},
        error_message=a.error_message,
        requested_by_email=a.requested_by_email,
        executed_at=a.executed_at.isoformat() if a.executed_at else None,
        created_at=a.created_at.isoformat(),
        logs=[
            {
                "id": l.id,
                "level": l.level,
                "message": l.message,
                "created_at": l.created_at.isoformat(),
            }
            for l in sorted(a.logs or [], key=lambda x: x.created_at)
        ],
    )


@router.get("/summary", response_model=ResponseSummaryResponse, summary="Response operations summary and action registry")
def summary(
    ctx: AuthContext = Depends(require_permission("response:read")),
    db: Session = Depends(get_db),
) -> ResponseSummaryResponse:
    data: dict[str, Any] = get_response_summary(db, tenant_id=ctx.tenant.id)
    return ResponseSummaryResponse(**data)


@router.get("/actions", response_model=list[ResponseActionItem], summary="List response action execution history")
def list_actions(
    status_filter: str | None = Query(default=None, alias="status", max_length=32),
    limit: int = Query(default=50, ge=1, le=200),
    ctx: AuthContext = Depends(require_permission("response:read")),
    db: Session = Depends(get_db),
) -> list[ResponseActionItem]:
    rows = list_response_actions(db, tenant_id=ctx.tenant.id, status=status_filter, limit=limit)
    return [_to_item(r) for r in rows]


@router.post("/execute", response_model=ResponseActionItem, summary="Execute or dry-run a controlled response action")
def execute(
    payload: ExecuteActionBody,
    ctx: AuthContext = Depends(require_permission("response:execute")),
    db: Session = Depends(get_db),
) -> ResponseActionItem:
    key = f"soar:{ctx.tenant.id}:{ctx.user.id}"
    if soar_rate_limiter.is_limited(key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="SOAR action rate limit exceeded.",
        )
    soar_rate_limiter.record_failure(key)
    try:
        action = execute_response_action(
            db,
            tenant_id=ctx.tenant.id,
            action_type=payload.action_type,
            target_type=payload.target_type,
            target_id=payload.target_id,
            parameters=payload.parameters,
            actor_user_id=ctx.user.id,
            actor_email=ctx.user.email,
            dry_run=payload.dry_run,
            approval_request_id=payload.approval_request_id,
            idempotency_key=payload.idempotency_key,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    record_audit_event(
        db,
        action="response.action_executed",
        outcome=action.status,
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="response_action",
        target_id=action.action_code,
        detail=f"{action.action_type} status={action.status} dry_run={action.dry_run}",
    )
    return _to_item(action)
