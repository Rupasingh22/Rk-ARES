"""Invitation-based user registration endpoints (controlled tenant onboarding)."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.core.permissions import DEFAULT_INVITED_ROLE_NAME
from app.core.rate_limit import registration_rate_limiter
from app.db.models import TenantInvitation
from app.db.session import get_db
from app.services.audit import record_audit_event
from app.services.invitations import (
    create_tenant_invitation,
    register_with_invitation,
    validate_password_policy,
)

router = APIRouter(tags=["registration"])


class RegisterRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=256)
    confirm_password: str = Field(min_length=1, max_length=256)
    invitation_code: str = Field(min_length=6, max_length=128)


class RegisterResponse(BaseModel):
    status: str
    message: str
    default_role: str


class CreateInvitationRequest(BaseModel):
    email_restriction: str | None = Field(default=None, max_length=255)
    ttl_hours: int = Field(default=72, ge=1, le=720)


class InvitationCreatedResponse(BaseModel):
    id: str
    tenant_id: str
    email_restriction: str | None
    default_role_name: str
    expires_at: str
    # Returned ONLY once at creation time; DB stores only SHA-256 hash
    invitation_code: str


class InvitationSummaryResponse(BaseModel):
    id: str
    email_restriction: str | None
    default_role_name: str
    expires_at: str
    used_at: str | None
    is_revoked: bool
    created_at: str


def _reg_limit_key(request: Request, email: str) -> str:
    ip = request.client.host if request.client else "unknown"
    return f"reg:{ip}:{email.strip().lower()}"


@router.post(
    "/auth/register",
    response_model=RegisterResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account using a single-use tenant invitation",
)
def register(
    payload: RegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> RegisterResponse:
    limit_key = _reg_limit_key(request, payload.email)
    if registration_rate_limiter.is_limited(limit_key):
        record_audit_event(
            db,
            action="auth.register_rate_limited",
            outcome="denied",
            actor_email=payload.email.strip().lower(),
            target_type="registration",
            detail="Registration blocked by rate limiter",
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many registration attempts. Please wait before trying again.",
        )

    if payload.password != payload.confirm_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Passwords do not match",
        )

    policy_error = validate_password_policy(payload.password)
    if policy_error:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=policy_error,
        )

    user, invitation, reason = register_with_invitation(
        db,
        full_name=payload.full_name,
        email=payload.email,
        password=payload.password,
        invitation_code=payload.invitation_code,
    )
    if reason != "ok" or user is None:
        registration_rate_limiter.record_failure(limit_key)
        record_audit_event(
            db,
            action="auth.register_failed",
            outcome="failure",
            tenant_id=invitation.tenant_id if invitation else None,
            actor_email=payload.email.strip().lower(),
            target_type="invitation",
            target_id=invitation.id if invitation else None,
            detail=f"Registration denied ({reason})",
        )
        # Generic error to prevent account / invitation enumeration
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unable to complete registration. Verify your invitation code and details.",
        )

    registration_rate_limiter.reset(limit_key)
    record_audit_event(
        db,
        action="auth.register_succeeded",
        outcome="success",
        tenant_id=user.tenant_id,
        actor_user_id=user.id,
        actor_email=user.email,
        target_type="user",
        target_id=user.id,
        detail=f"Registered via invitation with default role '{DEFAULT_INVITED_ROLE_NAME}'",
    )
    return RegisterResponse(
        status="created",
        message="Account created successfully. You can now sign in.",
        default_role=DEFAULT_INVITED_ROLE_NAME,
    )


@router.post(
    "/invitations",
    response_model=InvitationCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a single-use registration invitation for the authenticated tenant",
)
def create_invitation(
    payload: CreateInvitationRequest,
    ctx: AuthContext = Depends(require_permission("invitations:manage")),
    db: Session = Depends(get_db),
) -> InvitationCreatedResponse:
    invitation, raw_token = create_tenant_invitation(
        db,
        tenant_id=ctx.tenant.id,
        created_by_user_id=ctx.user.id,
        email_restriction=payload.email_restriction,
        ttl_hours=payload.ttl_hours,
    )
    record_audit_event(
        db,
        action="invitation.created",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="invitation",
        target_id=invitation.id,
        detail="Created single-use tenant registration invitation",
    )
    exp = invitation.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    return InvitationCreatedResponse(
        id=invitation.id,
        tenant_id=invitation.tenant_id,
        email_restriction=invitation.email_restriction,
        default_role_name=invitation.default_role_name,
        expires_at=exp.isoformat(),
        invitation_code=raw_token,
    )


@router.get(
    "/invitations",
    response_model=list[InvitationSummaryResponse],
    summary="List registration invitations for the authenticated tenant",
)
def list_invitations(
    ctx: AuthContext = Depends(require_permission("invitations:manage")),
    db: Session = Depends(get_db),
) -> list[InvitationSummaryResponse]:
    rows = list(
        db.scalars(
            select(TenantInvitation)
            .where(TenantInvitation.tenant_id == ctx.tenant.id)
            .order_by(TenantInvitation.created_at.desc())
        )
    )
    return [
        InvitationSummaryResponse(
            id=row.id,
            email_restriction=row.email_restriction,
            default_role_name=row.default_role_name,
            expires_at=row.expires_at.isoformat(),
            used_at=row.used_at.isoformat() if row.used_at else None,
            is_revoked=row.is_revoked,
            created_at=row.created_at.isoformat(),
        )
        for row in rows
    ]
