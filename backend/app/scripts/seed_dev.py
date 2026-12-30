"""Explicit, idempotent development seed script for RK-ARES Phase 3.

Usage (PowerShell):
    $env:APP_ENV="development"
    $env:RK_ARES_SEED_ADMIN_PASSWORD="<prompt or env value>"
    $env:RK_ARES_SEED_USER_PASSWORD="<prompt or env value>"
    .\\.venv\\Scripts\\python.exe -m app.scripts.seed_dev

If password env vars are not set, the script prompts interactively via getpass.
Never hardcodes passwords and refuses to run when APP_ENV is 'production'.
"""

import getpass
import os
import sys

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.permissions import PERMISSION_DEFINITIONS, ROLE_PERMISSION_MATRIX
from app.core.security import hash_password
from app.db.models import Permission, Role, RolePermission, Tenant, User, UserRole
from app.db.session import SessionLocal
from app.services.detections import ensure_default_detection_rules


def ensure_permissions(db: Session) -> dict[str, Permission]:
    perm_map: dict[str, Permission] = {}
    for pdef in PERMISSION_DEFINITIONS:
        existing = db.scalar(select(Permission).where(Permission.code == pdef.code))
        if existing is None:
            existing = Permission(
                code=pdef.code,
                description=pdef.description,
                category=pdef.category,
            )
            db.add(existing)
            db.flush()
        perm_map[pdef.code] = existing
    return perm_map


def ensure_tenant(db: Session, *, slug: str, name: str) -> Tenant:
    tenant = db.scalar(select(Tenant).where(Tenant.slug == slug))
    if tenant is None:
        tenant = Tenant(slug=slug, name=name, is_active=True)
        db.add(tenant)
        db.flush()
    return tenant


def ensure_roles(
    db: Session, *, tenant: Tenant, perm_map: dict[str, Permission]
) -> dict[str, Role]:
    role_map: dict[str, Role] = {}
    for role_name, perm_codes in ROLE_PERMISSION_MATRIX.items():
        role = db.scalar(
            select(Role).where(Role.tenant_id == tenant.id, Role.name == role_name)
        )
        if role is None:
            role = Role(
                tenant_id=tenant.id,
                name=role_name,
                description=f"System role: {role_name}",
                is_system=True,
            )
            db.add(role)
            db.flush()
        for code in perm_codes:
            perm = perm_map[code]
            link = db.scalar(
                select(RolePermission).where(
                    RolePermission.role_id == role.id,
                    RolePermission.permission_id == perm.id,
                )
            )
            if link is None:
                db.add(RolePermission(role_id=role.id, permission_id=perm.id))
        role_map[role_name] = role
    return role_map


def ensure_user_with_role(
    db: Session,
    *,
    tenant: Tenant,
    email: str,
    full_name: str,
    password: str,
    role: Role,
    is_active: bool = True,
) -> User:
    normalized = email.strip().lower()
    user = db.scalar(
        select(User).where(User.tenant_id == tenant.id, User.email == normalized)
    )
    if user is None:
        user = User(
            tenant_id=tenant.id,
            email=normalized,
            full_name=full_name,
            password_hash=hash_password(password),
            is_active=is_active,
        )
        db.add(user)
        db.flush()

    link = db.scalar(
        select(UserRole).where(
            UserRole.tenant_id == tenant.id,
            UserRole.user_id == user.id,
            UserRole.role_id == role.id,
        )
    )
    if link is None:
        db.add(UserRole(tenant_id=tenant.id, user_id=user.id, role_id=role.id))
    return user


def _resolve_password(env_name: str, prompt_label: str) -> str:
    value = os.environ.get(env_name, "")
    if value:
        return value
    if not sys.stdin.isatty():
        raise RuntimeError(
            f"Missing {env_name}. Set {env_name} in the environment or run interactively."
        )
    entered = getpass.getpass(f"Enter password for {prompt_label}: ")
    if len(entered) < 10:
        raise ValueError("Seed password must be at least 10 characters.")
    return entered


def seed_development_data(
    db: Session,
    *,
    admin_password: str,
    user_password: str,
) -> None:
    perm_map = ensure_permissions(db)

    tenant_a = ensure_tenant(db, slug="alpha-cyber", name="Alpha Cyber Defense (Demo)")
    tenant_b = ensure_tenant(db, slug="beta-secops", name="Beta SecOps Labs (Demo)")

    roles_a = ensure_roles(db, tenant=tenant_a, perm_map=perm_map)
    roles_b = ensure_roles(db, tenant=tenant_b, perm_map=perm_map)

    ensure_user_with_role(
        db,
        tenant=tenant_a,
        email="admin@alpha.example.com",
        full_name="Alpha Platform Admin",
        password=admin_password,
        role=roles_a["Platform Administrator"],
    )
    ensure_user_with_role(
        db,
        tenant=tenant_a,
        email="analyst@alpha.example.com",
        full_name="Alpha SOC Analyst",
        password=user_password,
        role=roles_a["SOC Analyst"],
    )
    ensure_user_with_role(
        db,
        tenant=tenant_a,
        email="auditor@alpha.example.com",
        full_name="Alpha Auditor",
        password=user_password,
        role=roles_a["Auditor / Read-only Reviewer"],
    )

    ensure_user_with_role(
        db,
        tenant=tenant_b,
        email="admin@beta.example.com",
        full_name="Beta Platform Admin",
        password=admin_password,
        role=roles_b["Platform Administrator"],
    )
    ensure_user_with_role(
        db,
        tenant=tenant_b,
        email="analyst@beta.example.com",
        full_name="Beta SOC Analyst",
        password=user_password,
        role=roles_b["SOC Analyst"],
    )

    db.commit()
    ensure_default_detection_rules(db, tenant_id=tenant_a.id)
    ensure_default_detection_rules(db, tenant_id=tenant_b.id)


def main() -> None:
    if settings.APP_ENV.lower() == "production":
        print("Refusing to run development seed script in production.", file=sys.stderr)
        sys.exit(1)

    admin_password = _resolve_password("RK_ARES_SEED_ADMIN_PASSWORD", "seeded admins")
    user_password = _resolve_password("RK_ARES_SEED_USER_PASSWORD", "seeded standard users")

    with SessionLocal() as db:
        seed_development_data(
            db,
            admin_password=admin_password,
            user_password=user_password,
        )
    print("Development seed completed successfully (2 tenants, 7 roles each, 5 users).")


if __name__ == "__main__":
    main()
