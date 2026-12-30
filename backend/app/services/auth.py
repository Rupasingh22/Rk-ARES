"""Authentication, session lifecycle, and tenant-scoped user/role management."""

from datetime import datetime, timedelta, timezone
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.core.config import settings
from app.core.security import (
    create_session_jwt,
    generate_csrf_token,
    hash_csrf_token,
    verify_password,
)
from app.db.models import (
    AuthSession,
    Role,
    RolePermission,
    Tenant,
    User,
    UserRole,
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def get_user_roles_and_permissions(
    db: Session, *, user_id: str, tenant_id: str
) -> tuple[list[Role], set[str]]:
    """Return roles and aggregated permission codes for a user within their tenant."""
    roles = list(
        db.scalars(
            select(Role)
            .join(UserRole, UserRole.role_id == Role.id)
            .options(joinedload(Role.role_permissions).joinedload(RolePermission.permission))
            .where(
                UserRole.user_id == user_id,
                UserRole.tenant_id == tenant_id,
                Role.tenant_id == tenant_id,
            )
            .order_by(Role.name.asc())
        ).unique()
    )
    permissions: set[str] = set()
    for role in roles:
        for rp in role.role_permissions:
            permissions.add(rp.permission.code)
    return roles, permissions


def authenticate_user(
    db: Session, *, email: str, password: str, tenant_slug: str | None = None
) -> tuple[User | None, str]:
    """Authenticate a user by email (and optional tenant slug).

    Returns (user, reason_code) where reason_code is one of:
    'ok', 'invalid_credentials', 'inactive_user', 'inactive_tenant'.
    """
    normalized_email = email.strip().lower()
    query = (
        select(User)
        .join(Tenant, Tenant.id == User.tenant_id)
        .options(joinedload(User.tenant))
        .where(User.email == normalized_email)
    )
    if tenant_slug:
        query = query.where(Tenant.slug == tenant_slug.strip().lower())

    candidates = list(db.scalars(query).unique())
    if len(candidates) != 1:
        # Either no match or ambiguous email across tenants without tenant_slug
        return None, "invalid_credentials"

    user = candidates[0]
    if not verify_password(password, user.password_hash):
        return None, "invalid_credentials"
    if not user.is_active:
        return user, "inactive_user"
    if not user.tenant.is_active:
        return user, "inactive_tenant"
    return user, "ok"


def create_authenticated_session(
    db: Session, *, user: User
) -> tuple[AuthSession, str, str]:
    """Create a server-side AuthSession, signed JWT, and raw CSRF token."""
    session_id = str(uuid.uuid4())
    csrf_token = generate_csrf_token()
    expires_at = _utcnow() + timedelta(minutes=settings.AUTH_SESSION_TTL_MINUTES)

    auth_session = AuthSession(
        id=session_id,
        tenant_id=user.tenant_id,
        user_id=user.id,
        csrf_token_hash=hash_csrf_token(csrf_token),
        expires_at=expires_at,
    )
    db.add(auth_session)
    db.commit()
    db.refresh(auth_session)

    token, _ = create_session_jwt(
        user_id=user.id,
        tenant_id=user.tenant_id,
        session_id=session_id,
        expires_at=expires_at,
    )
    return auth_session, token, csrf_token


def revoke_session(db: Session, *, auth_session: AuthSession) -> None:
    """Invalidate a server-side session immediately."""
    auth_session.revoked_at = _utcnow()
    db.add(auth_session)
    db.commit()


def is_session_active(auth_session: AuthSession) -> bool:
    if auth_session.revoked_at is not None:
        return False
    exp = auth_session.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    return exp > _utcnow()


def list_tenant_users(db: Session, *, tenant_id: str) -> list[User]:
    return list(
        db.scalars(
            select(User)
            .where(User.tenant_id == tenant_id)
            .order_by(User.email.asc())
        )
    )


def get_tenant_user(db: Session, *, user_id: str, tenant_id: str) -> User | None:
    return db.scalar(
        select(User).where(User.id == user_id, User.tenant_id == tenant_id)
    )


def get_tenant_role(db: Session, *, role_id: str, tenant_id: str) -> Role | None:
    return db.scalar(
        select(Role).where(Role.id == role_id, Role.tenant_id == tenant_id)
    )
