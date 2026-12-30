from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.session import get_db
from app.services.audit import list_audit_records

router = APIRouter(prefix="/audit", tags=["audit"])


class AuditRecordResponse(BaseModel):
    id: str
    tenant_id: str | None
    actor_user_id: str | None
    actor_email: str | None
    action: str
    target_type: str
    target_id: str | None
    outcome: str
    correlation_id: str
    detail: str
    timestamp: str


class AuditListResponse(BaseModel):
    items: list[AuditRecordResponse]
    total: int
    page: int
    page_size: int


@router.get("", response_model=AuditListResponse, summary="List tenant-scoped audit records")
def get_audit_records(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    action: str | None = Query(default=None, max_length=80),
    outcome: str | None = Query(default=None, max_length=32),
    ctx: AuthContext = Depends(require_permission("audit:read")),
    db: Session = Depends(get_db),
) -> AuditListResponse:
    rows, total = list_audit_records(
        db,
        tenant_id=ctx.tenant.id,
        page=page,
        page_size=page_size,
        action=action,
        outcome=outcome,
    )
    return AuditListResponse(
        items=[
            AuditRecordResponse(
                id=row.id,
                tenant_id=row.tenant_id,
                actor_user_id=row.actor_user_id,
                actor_email=row.actor_email,
                action=row.action,
                target_type=row.target_type,
                target_id=row.target_id,
                outcome=row.outcome,
                correlation_id=row.correlation_id,
                detail=row.detail,
                timestamp=row.timestamp.isoformat(),
            )
            for row in rows
        ],
        total=total,
        page=page,
        page_size=page_size,
    )
