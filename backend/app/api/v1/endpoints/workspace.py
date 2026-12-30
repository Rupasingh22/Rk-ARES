"""Phase 8 Unified SOC Analyst Workspace endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.session import get_db
from app.services.workspace import get_analyst_workspace

router = APIRouter(prefix="/workspace", tags=["workspace"])


@router.get("")
def analyst_workspace(
    ctx: AuthContext = Depends(require_permission("workspace:read")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    return get_analyst_workspace(
        db,
        tenant_id=ctx.tenant.id,
        user_id=ctx.user.id,
        user_email=ctx.user.email,
        permissions=ctx.permissions,
    )
