"""Phase 8 Entity Intelligence & Relationship Explorer endpoints."""

from __future__ import annotations

from datetime import timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.session import get_db
from app.services.entities import (
    get_entity_detail,
    get_entity_graph,
    list_entities,
    sync_entities_from_records,
)

router = APIRouter(prefix="/entities", tags=["entities"])


def _iso(dt: object) -> str | None:
    if dt is None:
        return None
    if hasattr(dt, "tzinfo"):
        return (dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).isoformat()  # type: ignore[union-attr]
    return str(dt)


@router.get("")
def get_entities(
    entity_type: str | None = Query(default=None),
    search: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    ctx: AuthContext = Depends(require_permission("entities:read")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    items, total = list_entities(
        db,
        tenant_id=ctx.tenant.id,
        entity_type=entity_type,
        search=search,
        page=page,
        page_size=page_size,
    )
    return {
        "items": [
            {
                "id": e.id,
                "entity_type": e.entity_type,
                "value": e.value,
                "display_name": e.display_name,
                "risk_score": e.risk_score,
                "first_seen_at": _iso(e.first_seen_at),
                "last_seen_at": _iso(e.last_seen_at),
            }
            for e in items
        ],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.post("/sync")
def sync_entities(
    ctx: AuthContext = Depends(require_permission("entities:read")),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    """Derive and update entity records and observed relationships from tenant data."""
    return sync_entities_from_records(db, tenant_id=ctx.tenant.id)


@router.get("/{entity_id}")
def entity_detail(
    entity_id: str,
    ctx: AuthContext = Depends(require_permission("entities:read")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    detail = get_entity_detail(db, tenant_id=ctx.tenant.id, entity_id=entity_id)
    if not detail:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Entity not found")
    return detail


@router.get("/{entity_id}/graph")
def entity_graph(
    entity_id: str,
    depth: int = Query(default=2, ge=1, le=3),
    max_nodes: int = Query(default=40, ge=5, le=60),
    ctx: AuthContext = Depends(require_permission("entities:read")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    graph = get_entity_graph(
        db,
        tenant_id=ctx.tenant.id,
        entity_id=entity_id,
        depth=depth,
        max_nodes=max_nodes,
    )
    if not graph:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Entity not found")
    return graph
