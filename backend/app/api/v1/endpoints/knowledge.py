"""Phase 9 Investigation Knowledge Base endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.models import AIKnowledgeEntry
from app.db.session import get_db
from app.services.knowledge import (
    create_knowledge_entry,
    list_knowledge_entries,
    review_knowledge_entry,
)

router = APIRouter(prefix="/knowledge", tags=["knowledge"])


class CreateKnowledgeRequest(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    summary: str = Field(min_length=5, max_length=4000)
    lessons_learned: str = Field(default="", max_length=4000)
    source_investigation_id: str | None = Field(default=None, max_length=36)
    evidence_refs: list[dict[str, object]] = Field(default_factory=list, max_length=25)
    tags: list[str] = Field(default_factory=list, max_length=15)


class ReviewKnowledgeRequest(BaseModel):
    review_status: str = Field(min_length=1, max_length=24)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return (dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).isoformat()


def _ser(k: AIKnowledgeEntry) -> dict[str, object]:
    return {
        "id": k.id,
        "title": k.title,
        "summary": k.summary,
        "lessons_learned": k.lessons_learned,
        "source_investigation_id": k.source_investigation_id,
        "evidence_refs": k.evidence_refs,
        "tags": k.tags,
        "review_status": k.review_status,
        "created_by_email": k.created_by_email,
        "reviewed_by_email": k.reviewed_by_email,
        "reviewed_at": _iso(k.reviewed_at),
        "created_at": _iso(k.created_at),
        "updated_at": _iso(k.updated_at),
    }


@router.get("")
def get_knowledge(
    search: str | None = Query(default=None),
    review_status: str | None = Query(default=None, alias="status"),
    ctx: AuthContext = Depends(require_permission("knowledge:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    return [
        _ser(k)
        for k in list_knowledge_entries(
            db, tenant_id=ctx.tenant.id, search=search, status_filter=review_status
        )
    ]


@router.post("", status_code=status.HTTP_201_CREATED)
def post_knowledge(
    body: CreateKnowledgeRequest,
    ctx: AuthContext = Depends(require_permission("knowledge:write")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    entry = create_knowledge_entry(
        db,
        tenant_id=ctx.tenant.id,
        title=body.title,
        summary=body.summary,
        lessons_learned=body.lessons_learned,
        source_investigation_id=body.source_investigation_id,
        evidence_refs=body.evidence_refs,
        tags=body.tags,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
    )
    return _ser(entry)


@router.post("/{entry_id}/review")
def post_review_knowledge(
    entry_id: str,
    body: ReviewKnowledgeRequest,
    ctx: AuthContext = Depends(require_permission("knowledge:review")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        entry = review_knowledge_entry(
            db,
            tenant_id=ctx.tenant.id,
            entry_id=entry_id,
            new_status=body.review_status,
            reviewer_user_id=ctx.user.id,
            reviewer_email=ctx.user.email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    if not entry:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Knowledge entry not found")
    return _ser(entry)
