"""Phase 8 Unified Security Timeline endpoint."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.session import get_db
from app.services.timeline import get_unified_timeline

router = APIRouter(prefix="/timeline", tags=["timeline"])


@router.get("")
def unified_timeline(
    event_types: str | None = Query(default=None, description="Comma-separated event types"),
    severity: str | None = Query(default=None),
    entity: str | None = Query(default=None),
    incident_id: str | None = Query(default=None),
    start: datetime | None = Query(default=None),
    end: datetime | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=40, ge=1, le=100),
    ctx: AuthContext = Depends(require_permission("soc:read")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    types_list = [t.strip() for t in event_types.split(",") if t.strip()] if event_types else None
    return get_unified_timeline(
        db,
        tenant_id=ctx.tenant.id,
        event_types=types_list,
        severity=severity,
        entity_value=entity,
        incident_id=incident_id,
        start=start,
        end=end,
        page=page,
        page_size=page_size,
    )
