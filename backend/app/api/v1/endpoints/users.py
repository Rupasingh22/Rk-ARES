"""Tenant-scoped user status and role assignment endpoints (for RBAC & isolation)."""

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.models import UserRole
from app.db.session import get_db
from app.services.audit import record_audit_event
from app.services.auth import (
    get_tenant_role,
    get_tenant_user,
    get_user_roles_and_permissions,
    list_tenant_users,
)

router = APIRouter(prefix="/users", tags=["users"])


class UserSummaryResponse(BaseModel):
    id: str
    email: str
    full_name: str
    is_active: bool
    tenant_id: str
    roles: list[str]


class UserStatusUpdateRequest(BaseModel):
    is_active: bool


class RoleAssignmentRequest(BaseModel):
    role_id: str


@router.get("", response_model=list[UserSummaryResponse], summary="List users in the authenticated tenant")
def list_users(
    ctx: AuthContext = Depends(require_permission("users:read")),
    db: Session = Depends(get_db),
) -> list[UserSummaryResponse]:
    users = list_tenant_users(db, tenant_id=ctx.tenant.id)
    result: list[UserSummaryResponse] = []
    for user in users:
        roles, _ = get_user_roles_and_permissions(db, user_id=user.id, tenant_id=ctx.tenant.id)
        result.append(
            UserSummaryResponse(
                id=user.id,
                email=user.email,
                full_name=user.full_name,
                is_active=user.is_active,
                tenant_id=user.tenant_id,
                roles=[r.name for r in roles],
            )
        )
    return result


@router.patch(
    "/{user_id}/status",
    response_model=UserSummaryResponse,
    summary="Activate or deactivate a user in the authenticated tenant",
)
def update_user_status(
    user_id: str,
    payload: UserStatusUpdateRequest,
    ctx: AuthContext = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
) -> UserSummaryResponse:
    target = get_tenant_user(db, user_id=user_id, tenant_id=ctx.tenant.id)
    if target is None:
        # Do not leak whether the user ID exists in another tenant
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    previous_status = target.is_active
    target.is_active = payload.is_active
    db.add(target)
    db.commit()
    db.refresh(target)

    record_audit_event(
        db,
        action="user.status_changed",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="user",
        target_id=target.id,
        detail=f"is_active changed from {previous_status} to {target.is_active}",
    )

    roles, _ = get_user_roles_and_permissions(db, user_id=target.id, tenant_id=ctx.tenant.id)
    return UserSummaryResponse(
        id=target.id,
        email=target.email,
        full_name=target.full_name,
        is_active=target.is_active,
        tenant_id=target.tenant_id,
        roles=[r.name for r in roles],
    )


@router.post(
    "/{user_id}/roles",
    response_model=UserSummaryResponse,
    summary="Assign a tenant-scoped role to a user in the same tenant",
)
def assign_role(
    user_id: str,
    payload: RoleAssignmentRequest,
    ctx: AuthContext = Depends(require_permission("roles:manage")),
    db: Session = Depends(get_db),
) -> UserSummaryResponse:
    target = get_tenant_user(db, user_id=user_id, tenant_id=ctx.tenant.id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    role = get_tenant_role(db, role_id=payload.role_id, tenant_id=ctx.tenant.id)
    if role is None:
        # Rejects cross-tenant role IDs without leaking existence
        record_audit_event(
            db,
            action="role.assignment_denied",
            outcome="denied",
            tenant_id=ctx.tenant.id,
            actor_user_id=ctx.user.id,
            actor_email=ctx.user.email,
            target_type="role",
            target_id=payload.role_id,
            detail="Role not found in authenticated tenant",
        )
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Role not found")

    existing = db.scalar(
        select(UserRole).where(
            UserRole.tenant_id == ctx.tenant.id,
            UserRole.user_id == target.id,
            UserRole.role_id == role.id,
        )
    )
    if existing is None:
        db.add(
            UserRole(
                tenant_id=ctx.tenant.id,
                user_id=target.id,
                role_id=role.id,
                assigned_by_user_id=ctx.user.id,
            )
        )
        db.commit()
        record_audit_event(
            db,
            action="role.assigned",
            outcome="success",
            tenant_id=ctx.tenant.id,
            actor_user_id=ctx.user.id,
            actor_email=ctx.user.email,
            target_type="user",
            target_id=target.id,
            detail=f"Assigned role '{role.name}'",
        )

    roles, _ = get_user_roles_and_permissions(db, user_id=target.id, tenant_id=ctx.tenant.id)
    return UserSummaryResponse(
        id=target.id,
        email=target.email,
        full_name=target.full_name,
        is_active=target.is_active,
        tenant_id=target.tenant_id,
        roles=[r.name for r in roles],
    )


@router.delete(
    "/{user_id}/roles/{role_id}",
    response_model=UserSummaryResponse,
    summary="Revoke a tenant-scoped role from a user in the same tenant",
)
def revoke_role(
    user_id: str,
    role_id: str,
    ctx: AuthContext = Depends(require_permission("roles:manage")),
    db: Session = Depends(get_db),
) -> UserSummaryResponse:
    target = get_tenant_user(db, user_id=user_id, tenant_id=ctx.tenant.id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    role = get_tenant_role(db, role_id=role_id, tenant_id=ctx.tenant.id)
    if role is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Role not found")

    assignment = db.scalar(
        select(UserRole).where(
            UserRole.tenant_id == ctx.tenant.id,
            UserRole.user_id == target.id,
            UserRole.role_id == role.id,
        )
    )
    if assignment is not None:
        db.delete(assignment)
        db.commit()
        record_audit_event(
            db,
            action="role.revoked",
            outcome="success",
            tenant_id=ctx.tenant.id,
            actor_user_id=ctx.user.id,
            actor_email=ctx.user.email,
            target_type="user",
            target_id=target.id,
            detail=f"Revoked role '{role.name}'",
        )

    roles, _ = get_user_roles_and_permissions(db, user_id=target.id, tenant_id=ctx.tenant.id)
    return UserSummaryResponse(
        id=target.id,
        email=target.email,
        full_name=target.full_name,
        is_active=target.is_active,
        tenant_id=target.tenant_id,
        roles=[r.name for r in roles],
    )
