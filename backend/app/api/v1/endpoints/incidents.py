"""Phase 7 Security Incident Management API endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.models import SecurityIncident
from app.db.session import get_db
from app.services.audit import record_audit_event
from app.services.incidents import (
    add_incident_evidence,
    add_incident_note,
    assign_incident,
    create_incident,
    get_incident_alert_counts,
    get_incident_detail,
    get_incident_summary,
    link_alert_to_incident,
    list_incidents,
    update_incident_severity,
    update_incident_status,
)

router = APIRouter(prefix="/incidents", tags=["incidents"])


class CreateIncidentRequest(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=4000)
    severity: str = Field(default="medium")
    priority: str = Field(default="p3")
    category: str = Field(default="general", max_length=64)
    alert_refs: list[str] = Field(default_factory=list, max_length=25)


class StatusUpdateRequest(BaseModel):
    status: str
    reason: str = Field(default="", max_length=200)


class SeverityUpdateRequest(BaseModel):
    severity: str


class AssignRequest(BaseModel):
    user_id: str | None = None


class LinkAlertRequest(BaseModel):
    alert_ref: str = Field(min_length=1, max_length=64)


class NoteRequest(BaseModel):
    content: str = Field(min_length=1, max_length=2000)


class EvidenceRequest(BaseModel):
    label: str = Field(min_length=1, max_length=120)
    reference: str = Field(min_length=1, max_length=512)
    evidence_type: str = Field(default="artifact", max_length=40)


class IncidentSummaryItem(BaseModel):
    id: str
    incident_code: str
    title: str
    description: str
    severity: str
    priority: str
    category: str
    status: str
    assigned_to_user_id: str | None
    assigned_to_email: str | None
    alert_count: int
    evidence_count: int
    created_at: str
    updated_at: str
    resolved_at: str | None
    closed_at: str | None


class IncidentListResponse(BaseModel):
    items: list[IncidentSummaryItem]
    total: int
    page: int
    page_size: int


class IncidentSummaryStats(BaseModel):
    total_incidents: int
    open_incidents: int
    critical_incidents: int
    by_status: dict[str, int]


class IncidentDetailResponse(IncidentSummaryItem):
    evidence_refs: list[dict[str, object]]
    related_alerts: list[dict[str, object]]
    related_events: list[dict[str, object]]
    notes: list[dict[str, object]]
    history: list[dict[str, object]]


def _to_summary(inc: SecurityIncident, alert_count: int = 0) -> IncidentSummaryItem:
    return IncidentSummaryItem(
        id=inc.id,
        incident_code=inc.incident_code,
        title=inc.title,
        description=inc.description,
        severity=inc.severity,
        priority=inc.priority,
        category=inc.category,
        status=inc.status,
        assigned_to_user_id=inc.assigned_to_user_id,
        assigned_to_email=inc.assigned_to_email,
        alert_count=alert_count,
        evidence_count=len(inc.evidence_refs or []),
        created_at=inc.created_at.isoformat(),
        updated_at=inc.updated_at.isoformat(),
        resolved_at=inc.resolved_at.isoformat() if inc.resolved_at else None,
        closed_at=inc.closed_at.isoformat() if inc.closed_at else None,
    )


def _to_detail(inc: SecurityIncident) -> IncidentDetailResponse:
    related_alerts: list[dict[str, object]] = []
    seen_event_ids: set[str] = set()
    related_events: list[dict[str, object]] = []
    for link in inc.alert_links or []:
        a = link.alert
        if a is None:
            continue
        related_alerts.append(
            {
                "id": a.id,
                "alert_code": a.alert_code,
                "title": a.title,
                "severity": a.severity,
                "status": a.status,
                "source_ip": a.source_ip,
                "username": a.username,
            }
        )
        for ae in a.alert_events or []:
            evt = ae.security_event
            if evt is not None and evt.id not in seen_event_ids:
                seen_event_ids.add(evt.id)
                related_events.append(
                    {
                        "id": evt.id,
                        "event_id": evt.event_id,
                        "event_category": evt.event_category,
                        "event_type": evt.event_type,
                        "severity": evt.severity,
                        "source_ip": evt.source_ip,
                        "event_timestamp": evt.event_timestamp.isoformat(),
                    }
                )
    base = _to_summary(inc, len(related_alerts))
    return IncidentDetailResponse(
        **base.model_dump(),
        evidence_refs=list(inc.evidence_refs or []),
        related_alerts=related_alerts,
        related_events=related_events,
        notes=[
            {
                "id": n.id,
                "author_name": n.author_name,
                "author_email": n.author_email,
                "content": n.content,
                "created_at": n.created_at.isoformat(),
            }
            for n in sorted(inc.notes or [], key=lambda x: x.created_at, reverse=True)
        ],
        history=[
            {
                "id": h.id,
                "action": h.action,
                "actor_email": h.actor_email,
                "detail": h.detail,
                "created_at": h.created_at.isoformat(),
            }
            for h in sorted(inc.history or [], key=lambda x: x.created_at, reverse=True)
        ],
    )


@router.get("/summary", response_model=IncidentSummaryStats, summary="Incident dashboard summary")
def summary(
    ctx: AuthContext = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
) -> IncidentSummaryStats:
    data: dict[str, Any] = get_incident_summary(db, tenant_id=ctx.tenant.id)
    return IncidentSummaryStats(**data)


@router.get("", response_model=IncidentListResponse, summary="List tenant security incidents")
def get_incidents(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    status_filter: str | None = Query(default=None, alias="status", max_length=32),
    severity: str | None = Query(default=None, max_length=24),
    assigned_to: str | None = Query(default=None, max_length=64),
    search: str | None = Query(default=None, max_length=120),
    ctx: AuthContext = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
) -> IncidentListResponse:
    rows, total = list_incidents(
        db,
        tenant_id=ctx.tenant.id,
        page=page,
        page_size=page_size,
        status=status_filter,
        severity=severity,
        assigned_to=assigned_to,
        search=search,
    )
    counts = get_incident_alert_counts(db, tenant_id=ctx.tenant.id)
    return IncidentListResponse(
        items=[_to_summary(r, counts.get(r.id, 0)) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.post("", response_model=IncidentSummaryItem, status_code=status.HTTP_201_CREATED, summary="Create a security incident")
def create_inc(
    payload: CreateIncidentRequest,
    ctx: AuthContext = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> IncidentSummaryItem:
    try:
        inc = create_incident(
            db,
            tenant_id=ctx.tenant.id,
            title=payload.title,
            description=payload.description,
            severity=payload.severity,
            priority=payload.priority,
            category=payload.category,
            alert_refs=payload.alert_refs,
            actor_user_id=ctx.user.id,
            actor_email=ctx.user.email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    record_audit_event(
        db,
        action="incident.created",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="incident",
        target_id=inc.incident_code,
        detail=f"{inc.title} ({inc.severity}/{inc.priority})",
    )
    counts = get_incident_alert_counts(db, tenant_id=ctx.tenant.id)
    return _to_summary(inc, counts.get(inc.id, 0))


@router.get("/{incident_ref}", response_model=IncidentDetailResponse, summary="Get incident details")
def get_inc(
    incident_ref: str,
    ctx: AuthContext = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
) -> IncidentDetailResponse:
    inc = get_incident_detail(db, tenant_id=ctx.tenant.id, incident_ref=incident_ref)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return _to_detail(inc)


@router.post("/{incident_ref}/alerts", response_model=IncidentDetailResponse, summary="Link an alert to an incident")
def link_alert(
    incident_ref: str,
    payload: LinkAlertRequest,
    ctx: AuthContext = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> IncidentDetailResponse:
    inc = get_incident_detail(db, tenant_id=ctx.tenant.id, incident_ref=incident_ref)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    ok, err = link_alert_to_incident(
        db,
        incident=inc,
        alert_ref=payload.alert_ref,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
    )
    if not ok:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err)
    record_audit_event(
        db,
        action="incident.alert_linked",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="incident",
        target_id=inc.incident_code,
        detail=f"Linked {payload.alert_ref}",
    )
    refreshed = get_incident_detail(db, tenant_id=ctx.tenant.id, incident_ref=inc.id)
    assert refreshed is not None
    return _to_detail(refreshed)


@router.post("/{incident_ref}/status", response_model=IncidentSummaryItem, summary="Transition incident status")
def change_status(
    incident_ref: str,
    payload: StatusUpdateRequest,
    ctx: AuthContext = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> IncidentSummaryItem:
    if payload.status.strip().lower() == "closed" and "incidents:close" not in ctx.permissions:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Permission 'incidents:close' is required to close an incident",
        )
    inc = get_incident_detail(db, tenant_id=ctx.tenant.id, incident_ref=incident_ref)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    ok, err = update_incident_status(
        db,
        incident=inc,
        new_status=payload.status,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        reason=payload.reason,
    )
    if not ok:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err)
    record_audit_event(
        db,
        action="incident.status_changed",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="incident",
        target_id=inc.incident_code,
        detail=f"status={inc.status}",
    )
    counts = get_incident_alert_counts(db, tenant_id=ctx.tenant.id)
    return _to_summary(inc, counts.get(inc.id, 0))


@router.post("/{incident_ref}/severity", response_model=IncidentSummaryItem, summary="Update incident severity")
def change_severity(
    incident_ref: str,
    payload: SeverityUpdateRequest,
    ctx: AuthContext = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> IncidentSummaryItem:
    inc = get_incident_detail(db, tenant_id=ctx.tenant.id, incident_ref=incident_ref)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    ok, err = update_incident_severity(
        db,
        incident=inc,
        severity=payload.severity,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
    )
    if not ok:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err)
    counts = get_incident_alert_counts(db, tenant_id=ctx.tenant.id)
    return _to_summary(inc, counts.get(inc.id, 0))


@router.post("/{incident_ref}/assign", response_model=IncidentSummaryItem, summary="Assign incident owner")
def assign(
    incident_ref: str,
    payload: AssignRequest,
    ctx: AuthContext = Depends(require_permission("incidents:assign")),
    db: Session = Depends(get_db),
) -> IncidentSummaryItem:
    inc = get_incident_detail(db, tenant_id=ctx.tenant.id, incident_ref=incident_ref)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    ok, err = assign_incident(
        db,
        incident=inc,
        assignee_user_id=payload.user_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
    )
    if not ok:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err)
    record_audit_event(
        db,
        action="incident.assigned",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="incident",
        target_id=inc.incident_code,
        detail=f"assigned_to={inc.assigned_to_email or 'unassigned'}",
    )
    counts = get_incident_alert_counts(db, tenant_id=ctx.tenant.id)
    return _to_summary(inc, counts.get(inc.id, 0))


@router.post("/{incident_ref}/notes", status_code=status.HTTP_201_CREATED, summary="Add investigation note to incident")
def add_note(
    incident_ref: str,
    payload: NoteRequest,
    ctx: AuthContext = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    inc = get_incident_detail(db, tenant_id=ctx.tenant.id, incident_ref=incident_ref)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    note = add_incident_note(
        db,
        incident=inc,
        author_user_id=ctx.user.id,
        author_email=ctx.user.email,
        author_name=ctx.user.full_name,
        content=payload.content,
    )
    record_audit_event(
        db,
        action="incident.note_added",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="incident",
        target_id=inc.incident_code,
        detail="Investigation note added",
    )
    return {
        "id": note.id,
        "author_name": note.author_name,
        "author_email": note.author_email,
        "content": note.content,
        "created_at": note.created_at.isoformat(),
    }


@router.post("/{incident_ref}/evidence", response_model=IncidentDetailResponse, summary="Add evidence reference to incident")
def add_evidence(
    incident_ref: str,
    payload: EvidenceRequest,
    ctx: AuthContext = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> IncidentDetailResponse:
    inc = get_incident_detail(db, tenant_id=ctx.tenant.id, incident_ref=incident_ref)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    add_incident_evidence(
        db,
        incident=inc,
        label=payload.label,
        reference=payload.reference,
        evidence_type=payload.evidence_type,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
    )
    refreshed = get_incident_detail(db, tenant_id=ctx.tenant.id, incident_ref=inc.id)
    assert refreshed is not None
    return _to_detail(refreshed)
