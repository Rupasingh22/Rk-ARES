"""Invitation-based controlled tenant registration & password policy helpers."""

from datetime import datetime, timedelta, timezone
import hashlib
import re
import secrets

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.permissions import DEFAULT_INVITED_ROLE_NAME
from app.core.security import hash_password
from app.db.models import Role, TenantInvitation, User, UserRole


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def hash_invitation_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


def validate_password_policy(password: str) -> str | None:
    """Return an error message if password fails policy, otherwise None."""
    if len(password) < 12:
        return "Password must be at least 12 characters long."
    if not re.search(r"[A-Z]", password):
        return "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return "Password must include at least one lowercase letter."
    if not re.search(r"\d", password):
        return "Password must include at least one number."
    if not re.search(r"[^A-Za-z0-9]", password):
        return "Password must include at least one special character."
    return None


def create_tenant_invitation(
    db: Session,
    *,
    tenant_id: str,
    created_by_user_id: str,
    email_restriction: str | None = None,
    ttl_hours: int | None = None,
) -> tuple[TenantInvitation, str]:
    """Create a single-use expiring invitation token; store only its SHA-256 hash."""
    raw_token = f"RKA-{secrets.token_urlsafe(24)}"
    hours = ttl_hours or settings.INVITATION_TTL_HOURS
    invitation = TenantInvitation(
        tenant_id=tenant_id,
        token_hash=hash_invitation_token(raw_token),
        email_restriction=email_restriction.strip().lower() if email_restriction else None,
        default_role_name=DEFAULT_INVITED_ROLE_NAME,
        created_by_user_id=created_by_user_id,
        expires_at=_utcnow() + timedelta(hours=hours),
    )
    db.add(invitation)
    db.commit()
    db.refresh(invitation)
    return invitation, raw_token


def register_with_invitation(
    db: Session,
    *,
    full_name: str,
    email: str,
    password: str,
    invitation_code: str,
) -> tuple[User | None, TenantInvitation | None, str]:
    """Register a user into an existing tenant via a valid single-use invitation.

    Always assigns DEFAULT_INVITED_ROLE_NAME (least privilege).
    Returns (user, invitation, reason_code).
    """
    normalized_email = email.strip().lower()
    token_hash = hash_invitation_token(invitation_code)
    invitation = db.scalar(
        select(TenantInvitation).where(TenantInvitation.token_hash == token_hash)
    )
    if invitation is None:
        return None, None, "invalid_invitation"
    if invitation.is_revoked:
        return None, invitation, "revoked_invitation"
    if invitation.used_at is not None:
        return None, invitation, "reused_invitation"

    exp = invitation.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp <= _utcnow():
        return None, invitation, "expired_invitation"

    if invitation.email_restriction and invitation.email_restriction != normalized_email:
        return None, invitation, "email_mismatch"

    existing_user = db.scalar(
        select(User).where(
            User.tenant_id == invitation.tenant_id,
            User.email == normalized_email,
        )
    )
    if existing_user is not None:
        return None, invitation, "duplicate_account"

    default_role = db.scalar(
        select(Role).where(
            Role.tenant_id == invitation.tenant_id,
            Role.name == DEFAULT_INVITED_ROLE_NAME,
        )
    )
    if default_role is None:
        return None, invitation, "missing_default_role"

    new_user = User(
        tenant_id=invitation.tenant_id,
        email=normalized_email,
        full_name=full_name.strip(),
        password_hash=hash_password(password),
        is_active=True,
    )
    db.add(new_user)
    db.flush()

    db.add(
        UserRole(
            tenant_id=invitation.tenant_id,
            user_id=new_user.id,
            role_id=default_role.id,
            assigned_by_user_id=invitation.created_by_user_id,
        )
    )
    invitation.used_at = _utcnow()
    invitation.used_by_user_id = new_user.id
    db.add(invitation)
    db.commit()
    db.refresh(new_user)
    return new_user, invitation, "ok"
