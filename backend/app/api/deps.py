"""FastAPI dependencies for authentication, CSRF, tenant isolation, and RBAC."""

from collections.abc import Callable
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.core.config import settings
from app.core.security import decode_session_jwt, verify_csrf_tokens
from app.db.models import AuthSession, Tenant, User
from app.db.session import get_db
from app.services.audit import record_audit_event
from app.services.auth import get_user_roles_and_permissions, is_session_active

SAFE_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


@dataclass(frozen=True)
class AuthContext:
    user: User
    tenant: Tenant
    session: AuthSession
    roles: list[str]
    permissions: frozenset[str]


def get_auth_context(
    request: Request,
    db: Session = Depends(get_db),
) -> AuthContext:
    """Validate HttpOnly session JWT cookie, server-side session, tenant, and user."""
    raw_token = request.cookies.get(settings.AUTH_COOKIE_NAME)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )

    payload = decode_session_jwt(raw_token)
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session",
        )

    session_id = str(payload["jti"])
    user_id = str(payload["sub"])
    tenant_id = str(payload["tid"])

    auth_session = db.scalar(
        select(AuthSession).where(
            AuthSession.id == session_id,
            AuthSession.user_id == user_id,
            AuthSession.tenant_id == tenant_id,
        )
    )
    if not auth_session or not is_session_active(auth_session):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session is expired or revoked",
        )

    user = db.scalar(
        select(User)
        .options(joinedload(User.tenant))
        .where(User.id == user_id, User.tenant_id == tenant_id)
    )
    if not user or not user.is_active or not user.tenant.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive",
        )

    # CSRF validation for cookie-authenticated state-changing requests
    if request.method.upper() not in SAFE_HTTP_METHODS:
        csrf_header = request.headers.get(settings.CSRF_HEADER_NAME, "")
        csrf_cookie = request.cookies.get(settings.CSRF_COOKIE_NAME, "")
        if not verify_csrf_tokens(csrf_header, csrf_cookie, auth_session.csrf_token_hash):
            record_audit_event(
                db,
                action="security.csrf_denied",
                outcome="denied",
                tenant_id=user.tenant_id,
                actor_user_id=user.id,
                actor_email=user.email,
                target_type="endpoint",
                target_id=request.url.path,
                detail=f"CSRF check failed on {request.method} {request.url.path}",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="CSRF validation failed",
            )

    roles, permissions = get_user_roles_and_permissions(
        db, user_id=user.id, tenant_id=user.tenant_id
    )
    return AuthContext(
        user=user,
        tenant=user.tenant,
        session=auth_session,
        roles=[role.name for role in roles],
        permissions=frozenset(permissions),
    )


def get_current_tenant_id(ctx: AuthContext = Depends(get_auth_context)) -> str:
    """Derive tenant identity exclusively from authenticated server-side context."""
    return ctx.tenant.id


def require_permission(permission_code: str) -> Callable[..., AuthContext]:
    """Enforce deny-by-default RBAC permission check and audit denials."""

    def _checker(
        request: Request,
        ctx: AuthContext = Depends(get_auth_context),
        db: Session = Depends(get_db),
    ) -> AuthContext:
        if permission_code not in ctx.permissions:
            record_audit_event(
                db,
                action="authz.permission_denied",
                outcome="denied",
                tenant_id=ctx.tenant.id,
                actor_user_id=ctx.user.id,
                actor_email=ctx.user.email,
                target_type="permission",
                target_id=permission_code,
                detail=f"Denied {request.method} {request.url.path}",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )
        return ctx

    return _checker
