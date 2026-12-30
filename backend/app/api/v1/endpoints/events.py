"""Phase 4 tenant-scoped synthetic security event ingestion and query endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.core.config import settings
from app.db.models import SecurityEvent
from app.db.session import get_db
from app.services.audit import record_audit_event
from app.services.detections import run_detection_engine
from app.services.events import (
    SUPPORTED_CATEGORIES,
    EventIngestInput,
    generate_synthetic_events,
    get_tenant_event_summary,
    list_tenant_events,
    normalize_and_store_event,
)

router = APIRouter(prefix="/events", tags=["events"])


class EventResponse(BaseModel):
    id: str
    event_id: str
    tenant_id: str
    source: str
    source_type: str
    event_category: str
    event_type: str
    event_timestamp: str
    ingestion_timestamp: str
    severity: str
    hostname: str | None
    source_ip: str | None
    destination_ip: str | None
    username: str | None
    asset_reference: str | None
    raw_payload: dict[str, Any]
    normalized_payload: dict[str, Any]
    correlation_id: str
    processing_status: str
    is_synthetic: bool


class EventListResponse(BaseModel):
    items: list[EventResponse]
    total: int
    page: int
    page_size: int


class EventSummaryResponse(BaseModel):
    total_events: int
    by_severity: dict[str, int]
    by_category: dict[str, int]
    sources: list[str]
    supported_categories: list[str]


class DetectionIngestSummary(BaseModel):
    run_id: str
    status: str
    rules_evaluated: int
    alerts_created: int
    alerts_deduplicated: int


class SingleIngestResponse(BaseModel):
    outcome: str
    event: EventResponse | None = None
    reason: str | None = None
    detection: DetectionIngestSummary | None = None


class BatchIngestRequest(BaseModel):
    events: list[EventIngestInput] = Field(min_length=1)


class BatchIngestResultItem(BaseModel):
    index: int
    outcome: str
    event_id: str | None = None
    reason: str | None = None


class BatchIngestResponse(BaseModel):
    received: int
    stored: int
    duplicates: int
    rejected: int
    results: list[BatchIngestResultItem]
    detection: DetectionIngestSummary | None = None


class SyntheticGenerateRequest(BaseModel):
    count: int = Field(default=10, ge=1, le=50)


def _to_response(row: SecurityEvent) -> EventResponse:
    return EventResponse(
        id=row.id,
        event_id=row.event_id,
        tenant_id=row.tenant_id,
        source=row.source,
        source_type=row.source_type,
        event_category=row.event_category,
        event_type=row.event_type,
        event_timestamp=row.event_timestamp.isoformat(),
        ingestion_timestamp=row.ingestion_timestamp.isoformat(),
        severity=row.severity,
        hostname=row.hostname,
        source_ip=row.source_ip,
        destination_ip=row.destination_ip,
        username=row.username,
        asset_reference=row.asset_reference,
        raw_payload=row.raw_payload,
        normalized_payload=row.normalized_payload,
        correlation_id=row.correlation_id,
        processing_status=row.processing_status,
        is_synthetic=row.is_synthetic,
    )


@router.get("/summary", response_model=EventSummaryResponse, summary="Aggregated tenant event summary")
def event_summary(
    ctx: AuthContext = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
) -> EventSummaryResponse:
    summary = get_tenant_event_summary(db, tenant_id=ctx.tenant.id)
    return EventSummaryResponse(
        total_events=summary["total_events"],
        by_severity=summary["by_severity"],
        by_category=summary["by_category"],
        sources=summary["sources"],
        supported_categories=list(SUPPORTED_CATEGORIES),
    )


@router.get("", response_model=EventListResponse, summary="List tenant-scoped security events")
def list_events(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    severity: str | None = Query(default=None, max_length=24),
    source: str | None = Query(default=None, max_length=80),
    category: str | None = Query(default=None, max_length=64),
    search: str | None = Query(default=None, max_length=120),
    since_hours: int | None = Query(default=None, ge=1, le=720),
    ctx: AuthContext = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
) -> EventListResponse:
    rows, total = list_tenant_events(
        db,
        tenant_id=ctx.tenant.id,
        page=page,
        page_size=page_size,
        severity=severity,
        source=source,
        category=category,
        search=search,
        since_hours=since_hours,
    )
    return EventListResponse(
        items=[_to_response(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/{event_id}", response_model=EventResponse, summary="Get tenant-scoped event detail")
def get_event_detail(
    event_id: str,
    ctx: AuthContext = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
) -> EventResponse:
    from sqlalchemy import select

    row = db.scalar(
        select(SecurityEvent).where(
            SecurityEvent.tenant_id == ctx.tenant.id,
            SecurityEvent.event_id == event_id,
        )
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
    return _to_response(row)


@router.post(
    "",
    response_model=SingleIngestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest and normalize a single security event",
)
def ingest_single_event(
    payload: EventIngestInput,
    ctx: AuthContext = Depends(require_permission("events:ingest")),
    db: Session = Depends(get_db),
) -> SingleIngestResponse:
    outcome, row, reason = normalize_and_store_event(
        db, tenant_id=ctx.tenant.id, item=payload
    )
    if outcome == "stored" and row is not None:
        db.commit()
        db.refresh(row)
        record_audit_event(
            db,
            action="events.ingested",
            outcome="success",
            tenant_id=ctx.tenant.id,
            actor_user_id=ctx.user.id,
            actor_email=ctx.user.email,
            target_type="event",
            target_id=row.event_id,
            detail=f"Single event stored ({row.event_category}/{row.severity})",
        )
        run = run_detection_engine(
            db,
            tenant_id=ctx.tenant.id,
            trigger_type="auto_ingest",
            triggered_by_user_id=ctx.user.id,
        )
        return SingleIngestResponse(
            outcome="stored",
            event=_to_response(row),
            detection=DetectionIngestSummary(
                run_id=run.id,
                status=run.status,
                rules_evaluated=run.rules_evaluated,
                alerts_created=run.alerts_created,
                alerts_deduplicated=run.alerts_deduplicated,
            ),
        )

    if outcome == "duplicate" and row is not None:
        record_audit_event(
            db,
            action="events.duplicate",
            outcome="ignored",
            tenant_id=ctx.tenant.id,
            actor_user_id=ctx.user.id,
            actor_email=ctx.user.email,
            target_type="event",
            target_id=row.event_id,
            detail="Duplicate event prevented",
        )
        return SingleIngestResponse(outcome="duplicate", event=_to_response(row), reason=reason)

    record_audit_event(
        db,
        action="events.rejected",
        outcome="failure",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="event",
        detail=reason or "Validation failed",
    )
    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail=reason or "Event validation failed",
    )


@router.post(
    "/batch",
    response_model=BatchIngestResponse,
    summary="Ingest and normalize a batch of security events",
)
def ingest_batch_events(
    payload: BatchIngestRequest,
    ctx: AuthContext = Depends(require_permission("events:ingest")),
    db: Session = Depends(get_db),
) -> BatchIngestResponse:
    if len(payload.events) > settings.EVENT_BATCH_MAX_SIZE:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Batch size exceeds maximum of {settings.EVENT_BATCH_MAX_SIZE} events",
        )

    stored = 0
    duplicates = 0
    rejected = 0
    results: list[BatchIngestResultItem] = []

    for idx, item in enumerate(payload.events):
        outcome, row, reason = normalize_and_store_event(
            db, tenant_id=ctx.tenant.id, item=item
        )
        if outcome == "stored" and row is not None:
            stored += 1
            results.append(BatchIngestResultItem(index=idx, outcome="stored", event_id=row.event_id))
        elif outcome == "duplicate" and row is not None:
            duplicates += 1
            results.append(
                BatchIngestResultItem(index=idx, outcome="duplicate", event_id=row.event_id, reason=reason)
            )
        else:
            rejected += 1
            results.append(BatchIngestResultItem(index=idx, outcome="rejected", reason=reason))

    db.commit()
    record_audit_event(
        db,
        action="events.batch_ingested",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="event_batch",
        detail=f"received={len(payload.events)} stored={stored} dup={duplicates} rej={rejected}",
    )
    det_summary: DetectionIngestSummary | None = None
    if stored > 0:
        run = run_detection_engine(
            db,
            tenant_id=ctx.tenant.id,
            trigger_type="auto_ingest",
            triggered_by_user_id=ctx.user.id,
        )
        det_summary = DetectionIngestSummary(
            run_id=run.id,
            status=run.status,
            rules_evaluated=run.rules_evaluated,
            alerts_created=run.alerts_created,
            alerts_deduplicated=run.alerts_deduplicated,
        )
    return BatchIngestResponse(
        received=len(payload.events),
        stored=stored,
        duplicates=duplicates,
        rejected=rejected,
        results=results,
        detection=det_summary,
    )


@router.post(
    "/generate-synthetic",
    response_model=BatchIngestResponse,
    summary="Generate and ingest fictional synthetic security events for the authenticated tenant",
)
def generate_and_ingest_synthetic(
    payload: SyntheticGenerateRequest,
    ctx: AuthContext = Depends(require_permission("events:ingest")),
    db: Session = Depends(get_db),
) -> BatchIngestResponse:
    generated = generate_synthetic_events(count=payload.count)
    stored = 0
    duplicates = 0
    rejected = 0
    results: list[BatchIngestResultItem] = []

    for idx, item in enumerate(generated):
        outcome, row, reason = normalize_and_store_event(
            db, tenant_id=ctx.tenant.id, item=item
        )
        if outcome == "stored" and row is not None:
            stored += 1
            results.append(BatchIngestResultItem(index=idx, outcome="stored", event_id=row.event_id))
        elif outcome == "duplicate" and row is not None:
            duplicates += 1
            results.append(
                BatchIngestResultItem(index=idx, outcome="duplicate", event_id=row.event_id, reason=reason)
            )
        else:
            rejected += 1
            results.append(BatchIngestResultItem(index=idx, outcome="rejected", reason=reason))

    db.commit()
    record_audit_event(
        db,
        action="events.synthetic_generated",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="event_batch",
        detail=f"synthetic generated={payload.count} stored={stored} dup={duplicates}",
    )
    det_summary: DetectionIngestSummary | None = None
    if stored > 0:
        run = run_detection_engine(
            db,
            tenant_id=ctx.tenant.id,
            trigger_type="auto_ingest",
            triggered_by_user_id=ctx.user.id,
        )
        det_summary = DetectionIngestSummary(
            run_id=run.id,
            status=run.status,
            rules_evaluated=run.rules_evaluated,
            alerts_created=run.alerts_created,
            alerts_deduplicated=run.alerts_deduplicated,
        )
    return BatchIngestResponse(
        received=len(generated),
        stored=stored,
        duplicates=duplicates,
        rejected=rejected,
        results=results,
        detection=det_summary,
    )
