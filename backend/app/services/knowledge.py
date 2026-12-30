"""Phase 9 Tenant-Scoped Investigation Knowledge Base service."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import AIKnowledgeEntry

VALID_KB_STATUSES: frozenset[str] = frozenset({"draft", "approved", "archived"})


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def list_knowledge_entries(
    db: Session,
    *,
    tenant_id: str,
    search: str | None = None,
    status_filter: str | None = None,
    limit: int = 50,
) -> list[AIKnowledgeEntry]:
    preds = [AIKnowledgeEntry.tenant_id == tenant_id]
    if status_filter and status_filter != "all":
        preds.append(AIKnowledgeEntry.review_status == status_filter)
    if search and search.strip():
        escaped = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        preds.append(
            or_(
                AIKnowledgeEntry.title.ilike(pattern, escape="\\"),
                AIKnowledgeEntry.summary.ilike(pattern, escape="\\"),
                AIKnowledgeEntry.lessons_learned.ilike(pattern, escape="\\"),
            )
        )
    return list(
        db.scalars(
            select(AIKnowledgeEntry)
            .where(*preds)
            .order_by(AIKnowledgeEntry.updated_at.desc())
            .limit(min(max(1, limit), 100))
        )
    )


def create_knowledge_entry(
    db: Session,
    *,
    tenant_id: str,
    title: str,
    summary: str,
    lessons_learned: str,
    source_investigation_id: str | None,
    evidence_refs: list[dict[str, object]],
    tags: list[str],
    actor_user_id: str,
    actor_email: str,
) -> AIKnowledgeEntry:
    entry = AIKnowledgeEntry(
        tenant_id=tenant_id,
        title=title.strip()[:200],
        summary=summary.strip()[:4000],
        lessons_learned=lessons_learned.strip()[:4000],
        source_investigation_id=source_investigation_id,
        evidence_refs=evidence_refs[:25],
        tags=[t.strip()[:40] for t in tags[:15] if t.strip()],
        review_status="draft",  # Never auto-treat unreviewed content as approved knowledge
        created_by_user_id=actor_user_id,
        created_by_email=actor_email,
        created_at=_utcnow(),
        updated_at=_utcnow(),
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def review_knowledge_entry(
    db: Session,
    *,
    tenant_id: str,
    entry_id: str,
    new_status: str,
    reviewer_user_id: str,
    reviewer_email: str,
) -> AIKnowledgeEntry | None:
    if new_status not in VALID_KB_STATUSES:
        raise ValueError(f"Invalid review_status '{new_status}'.")
    entry = db.scalar(
        select(AIKnowledgeEntry).where(
            AIKnowledgeEntry.tenant_id == tenant_id,
            AIKnowledgeEntry.id == entry_id,
        )
    )
    if not entry:
        return None
    entry.review_status = new_status
    entry.reviewed_by_user_id = reviewer_user_id
    entry.reviewed_by_email = reviewer_email
    entry.reviewed_at = _utcnow()
    entry.updated_at = _utcnow()
    db.commit()
    db.refresh(entry)
    return entry
