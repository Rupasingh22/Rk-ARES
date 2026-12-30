"""Append-only audit recording and tenant-scoped audit query service."""

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.correlation import get_correlation_id
from app.db.models import AuditRecord


def record_audit_event(
    db: Session,
    *,
    action: str,
    outcome: str,
    tenant_id: str | None = None,
    actor_user_id: str | None = None,
    actor_email: str | None = None,
    target_type: str = "",
    target_id: str | None = None,
    detail: str = "",
    commit: bool = True,
) -> AuditRecord:
    """Append an audit record without storing credentials, tokens, or secrets."""
    entry = AuditRecord(
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action=action,
        target_type=target_type,
        target_id=target_id,
        outcome=outcome,
        correlation_id=get_correlation_id(),
        detail=detail[:255],
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    return entry


def list_audit_records(
    db: Session,
    *,
    tenant_id: str,
    page: int = 1,
    page_size: int = 20,
    action: str | None = None,
    outcome: str | None = None,
) -> tuple[list[AuditRecord], int]:
    """Return paginated audit records strictly scoped to the authenticated tenant."""
    filters = [AuditRecord.tenant_id == tenant_id]
    if action:
        filters.append(AuditRecord.action == action)
    if outcome:
        filters.append(AuditRecord.outcome == outcome)

    total = db.scalar(select(func.count(AuditRecord.id)).where(*filters)) or 0
    rows = list(
        db.scalars(
            select(AuditRecord)
            .where(*filters)
            .order_by(AuditRecord.timestamp.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return rows, total
