"""Phase 7 SOAR Playbooks API endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.models import PlaybookExecution, SoarPlaybook
from app.db.session import get_db
from app.services.audit import record_audit_event
from app.services.playbooks import (
    cancel_execution,
    create_playbook,
    execute_playbook,
    get_playbook,
    list_executions,
    list_playbooks,
    update_playbook,
)

router = APIRouter(prefix="/playbooks", tags=["playbooks"])


class CreatePlaybookBody(BaseModel):
    playbook_code: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=2, max_length=160)
    description: str = Field(default="", max_length=2000)
    trigger_type: str = Field(default="manual")
    trigger_severities: list[str] = Field(default_factory=list)
    trigger_categories: list[str] = Field(default_factory=list)
    trigger_conditions: dict[str, object] = Field(default_factory=dict)
    steps: list[dict[str, object]] = Field(min_length=1, max_length=25)
    requires_approval: bool = False
    timeout_seconds: int = Field(default=30, ge=5, le=300)
    max_retries: int = Field(default=1, ge=0, le=5)
    is_enabled: bool = True


class UpdatePlaybookBody(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=160)
    description: str | None = Field(default=None, max_length=2000)
    trigger_type: str | None = None
    trigger_severities: list[str] | None = None
    trigger_categories: list[str] | None = None
    trigger_conditions: dict[str, object] | None = None
    steps: list[dict[str, object]] | None = None
    requires_approval: bool | None = None
    timeout_seconds: int | None = Field(default=None, ge=5, le=300)
    max_retries: int | None = Field(default=None, ge=0, le=5)
    is_enabled: bool | None = None


class ExecutePlaybookBody(BaseModel):
    trigger_entity_type: str | None = Field(default="manual", max_length=32)
    trigger_entity_id: str | None = Field(default=None, max_length=64)
    context: dict[str, object] = Field(default_factory=dict)
    dry_run: bool = False
    idempotency_key: str | None = Field(default=None, max_length=128)


class PlaybookResponse(BaseModel):
    id: str
    playbook_code: str
    name: str
    description: str
    is_enabled: bool
    version: int
    trigger_type: str
    trigger_severities: list[str]
    trigger_categories: list[str]
    trigger_conditions: dict[str, object]
    steps: list[dict[str, object]]
    requires_approval: bool
    timeout_seconds: int
    max_retries: int
    updated_at: str


class ExecutionStepItem(BaseModel):
    step_index: int
    step_name: str
    action_type: str
    status: str
    attempts: int
    output: dict[str, object]
    error_message: str
    approval_request_id: str | None


class PlaybookExecutionResponse(BaseModel):
    id: str
    execution_code: str
    playbook_id: str
    playbook_code: str | None
    playbook_version: int
    trigger_type: str
    trigger_entity_type: str | None
    trigger_entity_id: str | None
    status: str
    dry_run: bool
    error_message: str
    triggered_by_email: str | None
    started_at: str
    completed_at: str | None
    steps: list[ExecutionStepItem]


def _to_pb(pb: SoarPlaybook) -> PlaybookResponse:
    return PlaybookResponse(
        id=pb.id,
        playbook_code=pb.playbook_code,
        name=pb.name,
        description=pb.description,
        is_enabled=pb.is_enabled,
        version=pb.version,
        trigger_type=pb.trigger_type,
        trigger_severities=list(pb.trigger_severities or []),
        trigger_categories=list(pb.trigger_categories or []),
        trigger_conditions=dict(pb.trigger_conditions or {}),
        steps=list(pb.steps or []),
        requires_approval=pb.requires_approval,
        timeout_seconds=pb.timeout_seconds,
        max_retries=pb.max_retries,
        updated_at=pb.updated_at.isoformat(),
    )


def _to_exec(ex: PlaybookExecution, pb_code: str | None = None) -> PlaybookExecutionResponse:
    return PlaybookExecutionResponse(
        id=ex.id,
        execution_code=ex.execution_code,
        playbook_id=ex.playbook_id,
        playbook_code=pb_code or (ex.playbook.playbook_code if ex.playbook else None),
        playbook_version=ex.playbook_version,
        trigger_type=ex.trigger_type,
        trigger_entity_type=ex.trigger_entity_type,
        trigger_entity_id=ex.trigger_entity_id,
        status=ex.status,
        dry_run=ex.dry_run,
        error_message=ex.error_message,
        triggered_by_email=ex.triggered_by_email,
        started_at=ex.started_at.isoformat(),
        completed_at=ex.completed_at.isoformat() if ex.completed_at else None,
        steps=[
            ExecutionStepItem(
                step_index=s.step_index,
                step_name=s.step_name,
                action_type=s.action_type,
                status=s.status,
                attempts=s.attempts,
                output=dict(s.output or {}),
                error_message=s.error_message,
                approval_request_id=s.approval_request_id,
            )
            for s in sorted(ex.step_runs or [], key=lambda x: x.step_index)
        ],
    )


@router.get("", response_model=list[PlaybookResponse], summary="List tenant SOAR playbooks")
def get_all(
    ctx: AuthContext = Depends(require_permission("playbooks:read")),
    db: Session = Depends(get_db),
) -> list[PlaybookResponse]:
    return [_to_pb(p) for p in list_playbooks(db, tenant_id=ctx.tenant.id)]


@router.get("/executions", response_model=list[PlaybookExecutionResponse], summary="List playbook execution history")
def get_executions(
    playbook_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    ctx: AuthContext = Depends(require_permission("playbooks:read")),
    db: Session = Depends(get_db),
) -> list[PlaybookExecutionResponse]:
    rows = list_executions(db, tenant_id=ctx.tenant.id, playbook_id=playbook_id, limit=limit)
    return [_to_exec(r) for r in rows]


@router.post("", response_model=PlaybookResponse, status_code=status.HTTP_201_CREATED, summary="Create a SOAR playbook")
def create(
    payload: CreatePlaybookBody,
    ctx: AuthContext = Depends(require_permission("playbooks:write")),
    db: Session = Depends(get_db),
) -> PlaybookResponse:
    try:
        pb = create_playbook(
            db,
            tenant_id=ctx.tenant.id,
            actor_user_id=ctx.user.id,
            playbook_code=payload.playbook_code,
            name=payload.name,
            description=payload.description,
            trigger_type=payload.trigger_type,
            trigger_severities=payload.trigger_severities,
            trigger_categories=payload.trigger_categories,
            trigger_conditions=payload.trigger_conditions,
            steps=payload.steps,
            requires_approval=payload.requires_approval,
            timeout_seconds=payload.timeout_seconds,
            max_retries=payload.max_retries,
            is_enabled=payload.is_enabled,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Playbook code already exists")
    record_audit_event(
        db,
        action="playbook.created",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="playbook",
        target_id=pb.playbook_code,
        detail=f"Created v{pb.version} ({len(pb.steps)} steps)",
    )
    return _to_pb(pb)


@router.put("/{playbook_ref}", response_model=PlaybookResponse, summary="Update a SOAR playbook (increments version)")
def update(
    playbook_ref: str,
    payload: UpdatePlaybookBody,
    ctx: AuthContext = Depends(require_permission("playbooks:write")),
    db: Session = Depends(get_db),
) -> PlaybookResponse:
    pb = get_playbook(db, tenant_id=ctx.tenant.id, playbook_ref=playbook_ref)
    if pb is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Playbook not found")
    try:
        updated = update_playbook(
            db,
            pb=pb,
            actor_user_id=ctx.user.id,
            updates=payload.model_dump(exclude_unset=True),
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    record_audit_event(
        db,
        action="playbook.updated",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="playbook",
        target_id=updated.playbook_code,
        detail=f"Updated to v{updated.version} (enabled={updated.is_enabled})",
    )
    return _to_pb(updated)


@router.delete("/{playbook_ref}", summary="Delete a SOAR playbook")
def delete(
    playbook_ref: str,
    ctx: AuthContext = Depends(require_permission("playbooks:delete")),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    pb = get_playbook(db, tenant_id=ctx.tenant.id, playbook_ref=playbook_ref)
    if pb is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Playbook not found")
    code = pb.playbook_code
    db.delete(pb)
    db.commit()
    record_audit_event(
        db,
        action="playbook.deleted",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="playbook",
        target_id=code,
        detail=f"Deleted playbook {code}",
    )
    return {"status": "deleted", "playbook_code": code}


@router.post("/{playbook_ref}/execute", response_model=PlaybookExecutionResponse, summary="Execute or dry-run a SOAR playbook")
def run(
    playbook_ref: str,
    payload: ExecutePlaybookBody,
    ctx: AuthContext = Depends(require_permission("playbooks:execute")),
    db: Session = Depends(get_db),
) -> PlaybookExecutionResponse:
    pb = get_playbook(db, tenant_id=ctx.tenant.id, playbook_ref=playbook_ref)
    if pb is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Playbook not found")
    if not pb.is_enabled and not payload.dry_run:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Playbook is disabled")
    execution = execute_playbook(
        db,
        pb=pb,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        trigger_type="manual",
        trigger_entity_type=payload.trigger_entity_type,
        trigger_entity_id=payload.trigger_entity_id,
        context=payload.context,
        dry_run=payload.dry_run,
        idempotency_key=payload.idempotency_key,
    )
    record_audit_event(
        db,
        action="playbook.executed",
        outcome=execution.status,
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="playbook_execution",
        target_id=execution.execution_code,
        detail=f"pb={pb.playbook_code} v{pb.version} status={execution.status} dry_run={execution.dry_run}",
    )
    return _to_exec(execution, pb.playbook_code)


@router.post("/executions/{execution_ref}/cancel", response_model=PlaybookExecutionResponse, summary="Cancel an active or awaiting-approval execution")
def cancel(
    execution_ref: str,
    ctx: AuthContext = Depends(require_permission("playbooks:execute")),
    db: Session = Depends(get_db),
) -> PlaybookExecutionResponse:
    ex = db.scalar(
        select(PlaybookExecution).where(
            PlaybookExecution.tenant_id == ctx.tenant.id,
            (PlaybookExecution.id == execution_ref) | (PlaybookExecution.execution_code == execution_ref),
        )
    )
    if ex is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Execution not found")
    ok, err = cancel_execution(db, execution=ex)
    if not ok:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err)
    return _to_exec(ex)
