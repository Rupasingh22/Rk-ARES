"""Phase 8 Threat Hunting API endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.models import HuntingQueryHistory, SavedHuntingQuery
from app.db.session import get_db
from app.services.audit import record_audit_event
from app.services.hunting import (
    create_saved_query,
    delete_saved_query,
    execute_hunting_query,
    export_hunting_csv,
    get_hunting_schema,
    list_query_history,
    list_saved_queries,
    update_saved_query,
)

router = APIRouter(prefix="/hunting", tags=["hunting"])


class FilterCondition(BaseModel):
    field: str = Field(min_length=1, max_length=64)
    operator: str = Field(min_length=1, max_length=24)
    value: object


class HuntingSearchRequest(BaseModel):
    target_type: str = Field(default="events", max_length=32)
    filters: list[FilterCondition] = Field(default_factory=list, max_length=10)
    sort_by: str | None = Field(default=None, max_length=48)
    sort_dir: str = Field(default="desc", max_length=8)
    start: datetime | None = None
    end: datetime | None = None
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=25, ge=1, le=100)


class SaveQueryRequest(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    description: str = Field(default="", max_length=1000)
    target_type: str = Field(default="events", max_length=32)
    filters: list[FilterCondition] = Field(default_factory=list, max_length=10)
    sort_by: str = Field(default="event_timestamp", max_length=48)
    sort_dir: str = Field(default="desc", max_length=8)


class UpdateQueryRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=160)
    description: str | None = Field(default=None, max_length=1000)
    target_type: str | None = Field(default=None, max_length=32)
    filters: list[FilterCondition] | None = Field(default=None, max_length=10)
    sort_by: str | None = Field(default=None, max_length=48)
    sort_dir: str | None = Field(default=None, max_length=8)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return (dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).isoformat()


def _serialize_saved(q: SavedHuntingQuery) -> dict[str, object]:
    return {
        "id": q.id,
        "name": q.name,
        "description": q.description,
        "target_type": q.target_type,
        "filters": q.filters,
        "sort_by": q.sort_by,
        "sort_dir": q.sort_dir,
        "created_by_email": q.created_by_email,
        "created_at": _iso(q.created_at),
        "updated_at": _iso(q.updated_at),
    }


def _serialize_history(h: HuntingQueryHistory) -> dict[str, object]:
    return {
        "id": h.id,
        "saved_query_id": h.saved_query_id,
        "target_type": h.target_type,
        "filters": h.filters,
        "result_count": h.result_count,
        "duration_ms": h.duration_ms,
        "executed_by_email": h.executed_by_email,
        "executed_at": _iso(h.executed_at),
    }


@router.get("/schema")
def hunting_schema(
    ctx: AuthContext = Depends(require_permission("hunting:read")),
) -> dict[str, object]:
    return get_hunting_schema()


@router.post("/search")
def hunting_search(
    body: HuntingSearchRequest,
    ctx: AuthContext = Depends(require_permission("hunting:execute")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        result = execute_hunting_query(
            db,
            tenant_id=ctx.tenant.id,
            target_type=body.target_type,
            filters=[f.model_dump() for f in body.filters],
            sort_by=body.sort_by,
            sort_dir=body.sort_dir,
            start=body.start,
            end=body.end,
            page=body.page,
            page_size=body.page_size,
            actor_user_id=ctx.user.id,
            actor_email=ctx.user.email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return result


@router.post("/export")
def hunting_export_csv(
    body: HuntingSearchRequest,
    ctx: AuthContext = Depends(require_permission("reports:export")),
    db: Session = Depends(get_db),
) -> Response:
    if "hunting:execute" not in ctx.permissions:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
    try:
        csv_text, count = export_hunting_csv(
            db,
            tenant_id=ctx.tenant.id,
            target_type=body.target_type,
            filters=[f.model_dump() for f in body.filters],
            sort_by=body.sort_by,
            sort_dir=body.sort_dir,
            start=body.start,
            end=body.end,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    record_audit_event(
        db,
        action="hunting.export_csv",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type=body.target_type,
        detail=f"Exported {count} hunting rows as CSV",
    )
    return Response(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="rk-ares-hunting-{body.target_type}.csv"'},
    )


@router.get("/saved")
def get_saved_queries(
    ctx: AuthContext = Depends(require_permission("hunting:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    return [_serialize_saved(q) for q in list_saved_queries(db, tenant_id=ctx.tenant.id)]


@router.post("/saved", status_code=status.HTTP_201_CREATED)
def post_saved_query(
    body: SaveQueryRequest,
    ctx: AuthContext = Depends(require_permission("hunting:manage")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        obj = create_saved_query(
            db,
            tenant_id=ctx.tenant.id,
            name=body.name,
            description=body.description,
            target_type=body.target_type,
            filters=[f.model_dump() for f in body.filters],
            sort_by=body.sort_by,
            sort_dir=body.sort_dir,
            actor_user_id=ctx.user.id,
            actor_email=ctx.user.email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    record_audit_event(
        db,
        action="hunting.saved_query_created",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="saved_hunting_query",
        target_id=obj.id,
        detail=f"Created saved query '{obj.name}'",
    )
    return _serialize_saved(obj)


@router.put("/saved/{query_id}")
def put_saved_query(
    query_id: str,
    body: UpdateQueryRequest,
    ctx: AuthContext = Depends(require_permission("hunting:manage")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        obj = update_saved_query(
            db,
            tenant_id=ctx.tenant.id,
            query_id=query_id,
            name=body.name,
            description=body.description,
            target_type=body.target_type,
            filters=[f.model_dump() for f in body.filters] if body.filters is not None else None,
            sort_by=body.sort_by,
            sort_dir=body.sort_dir,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    if not obj:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Saved query not found")
    return _serialize_saved(obj)


@router.delete("/saved/{query_id}")
def remove_saved_query(
    query_id: str,
    ctx: AuthContext = Depends(require_permission("hunting:manage")),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    deleted = delete_saved_query(db, tenant_id=ctx.tenant.id, query_id=query_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Saved query not found")
    record_audit_event(
        db,
        action="hunting.saved_query_deleted",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="saved_hunting_query",
        target_id=query_id,
    )
    return {"deleted": True}


@router.post("/saved/{query_id}/execute")
def run_saved_query(
    query_id: str,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    ctx: AuthContext = Depends(require_permission("hunting:execute")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    saved = next(
        (q for q in list_saved_queries(db, tenant_id=ctx.tenant.id) if q.id == query_id),
        None,
    )
    if not saved:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Saved query not found")
    return execute_hunting_query(
        db,
        tenant_id=ctx.tenant.id,
        target_type=saved.target_type,
        filters=saved.filters or [],
        sort_by=saved.sort_by,
        sort_dir=saved.sort_dir,
        page=page,
        page_size=page_size,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        saved_query_id=saved.id,
    )


@router.get("/history")
def get_history(
    limit: int = Query(default=50, ge=1, le=200),
    ctx: AuthContext = Depends(require_permission("hunting:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    return [_serialize_history(h) for h in list_query_history(db, tenant_id=ctx.tenant.id, limit=limit)]
