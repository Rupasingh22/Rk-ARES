"""Phase 7 Human Approval Workflow service with expiration and separation-of-duties."""

from datetime import datetime, timedelta, timezone
import secrets
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.core.config import settings
from app.db.models import ApprovalHistory, ApprovalRequest, User


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _new_approval_code() -> str:
    return f"APR-{secrets.token_hex(4).upper()}"


def mark_expired_approvals(db: Session, *, tenant_id: str) -> int:
    """Transition any pending approval requests past expires_at to 'expired'."""
    now = _utcnow()
    pending = list(
        db.scalars(
            select(ApprovalRequest).where(
                ApprovalRequest.tenant_id == tenant_id,
                ApprovalRequest.status == "pending",
            )
        )
    )
    expired_count = 0
    for req in pending:
        if _as_utc(req.expires_at) <= now:
            req.status = "expired"
            req.updated_at = now
            db.add(req)
            db.add(
                ApprovalHistory(
                    tenant_id=tenant_id,
                    approval_request_id=req.id,
                    action="expired",
                    from_status="pending",
                    to_status="expired",
                    comment="Approval request expired before decision",
                )
            )
            expired_count += 1
    if expired_count > 0:
        db.commit()
    return expired_count


def create_approval_request(
    db: Session,
    *,
    tenant_id: str,
    action_type: str,
    target_type: str,
    target_id: str,
    parameters: dict[str, object] | None,
    reason: str,
    risk_level: str,
    requested_by_user_id: str,
    requested_by_email: str,
    assigned_approver_user_id: str | None = None,
    ttl_hours: int | None = None,
    require_separation_of_duties: bool = True,
    execution_id: str | None = None,
) -> ApprovalRequest:
    now = _utcnow()
    ttl = ttl_hours if ttl_hours is not None else settings.SOAR_APPROVAL_DEFAULT_TTL_HOURS
    assigned_email: str | None = None
    if assigned_approver_user_id:
        approver = db.scalar(
            select(User).where(
                User.id == assigned_approver_user_id,
                User.tenant_id == tenant_id,
                User.is_active.is_(True),
            )
        )
        if approver is None:
            raise ValueError("Assigned approver not found in your organization")
        assigned_email = approver.email

    req = ApprovalRequest(
        approval_code=_new_approval_code(),
        tenant_id=tenant_id,
        action_type=action_type.strip(),
        target_type=target_type.strip() or "entity",
        target_id=target_id.strip(),
        parameters=parameters or {},
        reason=reason.strip(),
        risk_level=risk_level.strip().lower() or "high",
        status="pending",
        requested_by_user_id=requested_by_user_id,
        requested_by_email=requested_by_email,
        assigned_approver_user_id=assigned_approver_user_id,
        assigned_approver_email=assigned_email,
        require_separation_of_duties=require_separation_of_duties,
        execution_id=execution_id,
        expires_at=now + timedelta(hours=max(1, min(168, ttl))),
    )
    db.add(req)
    db.flush()
    db.add(
        ApprovalHistory(
            tenant_id=tenant_id,
            approval_request_id=req.id,
            actor_user_id=requested_by_user_id,
            actor_email=requested_by_email,
            action="requested",
            to_status="pending",
            comment=f"Requested approval for {action_type} on {target_id}"[:255],
        )
    )
    db.commit()
    db.refresh(req)
    return req


def list_approval_requests(
    db: Session,
    *,
    tenant_id: str,
    status: str | None = None,
    limit: int = 50,
) -> list[ApprovalRequest]:
    mark_expired_approvals(db, tenant_id=tenant_id)
    filters: list[Any] = [ApprovalRequest.tenant_id == tenant_id]
    if status and status != "all":
        filters.append(ApprovalRequest.status == status.strip().lower())
    return list(
        db.scalars(
            select(ApprovalRequest)
            .options(joinedload(ApprovalRequest.history))
            .where(*filters)
            .order_by(ApprovalRequest.created_at.desc())
            .limit(max(1, min(200, limit)))
        ).unique()
    )


def get_approval_request(
    db: Session,
    *,
    tenant_id: str,
    approval_ref: str,
) -> ApprovalRequest | None:
    mark_expired_approvals(db, tenant_id=tenant_id)
    return db.execute(
        select(ApprovalRequest)
        .options(joinedload(ApprovalRequest.history))
        .where(
            ApprovalRequest.tenant_id == tenant_id,
            (ApprovalRequest.id == approval_ref) | (ApprovalRequest.approval_code == approval_ref),
        )
    ).unique().scalar_one_or_none()


def decide_approval_request(
    db: Session,
    *,
    req: ApprovalRequest,
    decision: str,
    actor_user_id: str,
    actor_email: str,
    comment: str = "",
) -> tuple[bool, str | None]:
    mark_expired_approvals(db, tenant_id=req.tenant_id)
    db.refresh(req)

    norm = decision.strip().lower()
    if norm not in ("approved", "rejected", "revoked"):
        return False, "Decision must be 'approved', 'rejected', or 'revoked'"

    if norm in ("approved", "rejected") and req.status != "pending":
        return False, f"Cannot {norm} request in status '{req.status}'"
    if norm == "revoked" and req.status not in ("pending", "approved"):
        return False, f"Cannot revoke request in status '{req.status}'"

    if norm == "approved" and _as_utc(req.expires_at) <= _utcnow():
        req.status = "expired"
        db.add(req)
        db.commit()
        return False, "Approval request has expired"

    # Separation of duties: requester cannot approve their own high-risk request
    if (
        norm == "approved"
        and req.require_separation_of_duties
        and req.requested_by_user_id == actor_user_id
    ):
        return False, "Separation of duties violation: requester cannot approve their own request"

    if norm == "rejected" and not comment.strip():
        return False, "A rejection reason comment is required"

    prev = req.status
    now = _utcnow()
    req.status = norm
    req.decided_by_user_id = actor_user_id
    req.decided_by_email = actor_email
    req.decision_comment = comment.strip()
    req.decided_at = now
    req.updated_at = now

    db.add(req)
    db.add(
        ApprovalHistory(
            tenant_id=req.tenant_id,
            approval_request_id=req.id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action=norm,
            from_status=prev,
            to_status=norm,
            comment=(comment.strip() or f"Request marked {norm}")[:255],
        )
    )
    db.commit()
    db.refresh(req)
    return True, None


def validate_approval_for_execution(
    db: Session,
    *,
    tenant_id: str,
    approval_request_id: str | None,
    expected_action_type: str,
) -> tuple[ApprovalRequest | None, str | None]:
    """Validate that an approval exists, belongs to tenant, matches action, is approved, and is unexpired."""
    if not approval_request_id:
        return None, "Human approval is required before executing this sensitive action"
    mark_expired_approvals(db, tenant_id=tenant_id)
    req = db.scalar(
        select(ApprovalRequest).where(
            ApprovalRequest.tenant_id == tenant_id,
            (ApprovalRequest.id == approval_request_id)
            | (ApprovalRequest.approval_code == approval_request_id),
        )
    )
    if req is None:
        return None, "Approval request not found in your organization"
    if req.action_type != expected_action_type:
        return None, f"Approval is for action '{req.action_type}', not '{expected_action_type}'"
    if req.status != "approved":
        return None, f"Approval request is '{req.status}', not 'approved'"
    if _as_utc(req.expires_at) <= _utcnow():
        req.status = "expired"
        db.add(req)
        db.commit()
        return None, "Approval request has expired"
    return req, None
