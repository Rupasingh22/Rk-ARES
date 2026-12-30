"""Phase 8 Detection Analytics endpoints."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.session import get_db
from app.services.soc_analytics import get_detection_analytics

router = APIRouter(prefix="/analytics", tags=["analytics"])


@router.get("/detections")
def detection_analytics(
    time_range: str = Query(default="30d", alias="range"),
    start: datetime | None = Query(default=None),
    end: datetime | None = Query(default=None),
    ctx: AuthContext = Depends(require_permission("analytics:read")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    return get_detection_analytics(
        db,
        tenant_id=ctx.tenant.id,
        time_range=time_range,
        start=start,
        end=end,
    )
