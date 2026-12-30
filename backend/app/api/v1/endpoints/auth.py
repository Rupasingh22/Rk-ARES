from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_auth_context
from app.core.config import settings
from app.core.rate_limit import login_rate_limiter
from app.db.session import get_db
from app.services.audit import record_audit_event
from app.services.auth import (
    authenticate_user,
    create_authenticated_session,
    get_user_roles_and_permissions,
    revoke_session,
)

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=256)
    tenant_slug: str | None = Field(default=None, max_length=64)


class TenantSummary(BaseModel):
    id: str
    slug: str
    name: str


class AuthenticatedUserResponse(BaseModel):
    id: str
    email: str
    full_name: str
    is_active: bool
    tenant: TenantSummary
    roles: list[str]
    permissions: list[str]
    session_expires_at: str


def _set_auth_cookies(response: Response, *, jwt_token: str, csrf_token: str) -> None:
    max_age = settings.AUTH_SESSION_TTL_MINUTES * 60
    secure = settings.effective_cookie_secure
    samesite = settings.AUTH_COOKIE_SAMESITE

    response.set_cookie(
        key=settings.AUTH_COOKIE_NAME,
        value=jwt_token,
        httponly=True,
        secure=secure,
        samesite=samesite,  # type: ignore[arg-type]
        max_age=max_age,
        path="/",
    )
    response.set_cookie(
        key=settings.CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        secure=secure,
        samesite=samesite,  # type: ignore[arg-type]
        max_age=max_age,
        path="/",
    )


def _clear_auth_cookies(response: Response) -> None:
    response.delete_cookie(key=settings.AUTH_COOKIE_NAME, path="/")
    response.delete_cookie(key=settings.CSRF_COOKIE_NAME, path="/")


def _rate_limit_key(request: Request, email: str) -> str:
    client_ip = request.client.host if request.client else "unknown"
    return f"{client_ip}:{email.strip().lower()}"


@router.post("/login", response_model=AuthenticatedUserResponse, summary="Authenticate and create session")
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthenticatedUserResponse:
    limit_key = _rate_limit_key(request, payload.email)
    if login_rate_limiter.is_limited(limit_key):
        record_audit_event(
            db,
            action="auth.login_rate_limited",
            outcome="denied",
            actor_email=payload.email.strip().lower(),
            target_type="auth",
            detail="Login attempt blocked by rate limiter",
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Please wait before trying again.",
        )

    user, reason = authenticate_user(
        db,
        email=payload.email,
        password=payload.password,
        tenant_slug=payload.tenant_slug,
    )
    if reason != "ok" or user is None:
        login_rate_limiter.record_failure(limit_key)
        record_audit_event(
            db,
            action="auth.login_failed",
            outcome="failure",
            tenant_id=user.tenant_id if user else None,
            actor_user_id=user.id if user else None,
            actor_email=payload.email.strip().lower(),
            target_type="user",
            target_id=user.id if user else None,
            detail=f"Login denied ({reason})",
        )
        # Always return generic invalid-credential message
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    login_rate_limiter.reset(limit_key)
    auth_session, jwt_token, csrf_token = create_authenticated_session(db, user=user)
    _set_auth_cookies(response, jwt_token=jwt_token, csrf_token=csrf_token)

    roles, permissions = get_user_roles_and_permissions(
        db, user_id=user.id, tenant_id=user.tenant_id
    )
    record_audit_event(
        db,
        action="auth.login_succeeded",
        outcome="success",
        tenant_id=user.tenant_id,
        actor_user_id=user.id,
        actor_email=user.email,
        target_type="session",
        target_id=auth_session.id,
        detail="Authenticated session established",
    )

    exp = auth_session.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)

    return AuthenticatedUserResponse(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        is_active=user.is_active,
        tenant=TenantSummary(id=user.tenant.id, slug=user.tenant.slug, name=user.tenant.name),
        roles=[role.name for role in roles],
        permissions=sorted(permissions),
        session_expires_at=exp.isoformat(),
    )


@router.post("/logout", summary="Invalidate current session and clear cookies")
def logout(
    response: Response,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    revoke_session(db, auth_session=ctx.session)
    _clear_auth_cookies(response)
    record_audit_event(
        db,
        action="auth.logout",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="session",
        target_id=ctx.session.id,
        detail="Authenticated session revoked",
    )
    return {"status": "logged_out"}


@router.get("/me", response_model=AuthenticatedUserResponse, summary="Return authenticated user context")
def me(ctx: AuthContext = Depends(get_auth_context)) -> AuthenticatedUserResponse:
    exp = ctx.session.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    return AuthenticatedUserResponse(
        id=ctx.user.id,
        email=ctx.user.email,
        full_name=ctx.user.full_name,
        is_active=ctx.user.is_active,
        tenant=TenantSummary(id=ctx.tenant.id, slug=ctx.tenant.slug, name=ctx.tenant.name),
        roles=ctx.roles,
        permissions=sorted(ctx.permissions),
        session_expires_at=exp.isoformat(),
    )
