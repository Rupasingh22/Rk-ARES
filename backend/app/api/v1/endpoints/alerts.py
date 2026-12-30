"""Phase 5 tenant-scoped security alert management and dashboard endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.models import SecurityAlert
from app.db.session import get_db
from app.services.alerts import (
    add_alert_note,
    assign_alert,
    get_alert_dashboard_summary,
    get_alert_detail,
    list_alerts,
    list_assignable_users,
    update_alert_status,
)
from app.services.audit import record_audit_event

router = APIRouter(prefix="/alerts", tags=["alerts"])


class AlertSummaryResponse(BaseModel):
    id: str
    alert_code: str
    tenant_id: str
    rule_id: str | None
    rule_code: str | None
    rule_name: str
    title: str
    description: str
    severity: str
    status: str
    category: str
    source: str | None
    source_ip: str | None
    hostname: str | None
    username: str | None
    asset_reference: str | None
    mitre_technique: str | None
    remediation: str
    event_count: int
    is_synthetic: bool
    assigned_to_user_id: str | None
    assigned_to_email: str | None
    first_seen_at: str
    last_seen_at: str
    detected_at: str
    acknowledged_at: str | None
    resolved_at: str | None
    created_at: str
    updated_at: str


class AlertLinkedEventResponse(BaseModel):
    id: str
    event_id: str
    event_category: str
    event_type: str
    severity: str
    source: str
    source_ip: str | None
    hostname: str | None
    username: str | None
    event_timestamp: str
    is_synthetic: bool


class AlertNoteResponse(BaseModel):
    id: str
    author_email: str
    author_name: str
    content: str
    created_at: str


class AlertHistoryResponse(BaseModel):
    id: str
    actor_email: str | None
    action: str
    from_value: str | None
    to_value: str | None
    detail: str
    created_at: str


class AlertDetailResponse(AlertSummaryResponse):
    related_events: list[AlertLinkedEventResponse]
    notes: list[AlertNoteResponse]
    history: list[AlertHistoryResponse]


class AlertListResponse(BaseModel):
    items: list[AlertSummaryResponse]
    total: int
    page: int
    page_size: int


class TopRuleItem(BaseModel):
    rule_code: str
    rule_name: str
    severity: str
    alert_count: int


class AlertTrendBucket(BaseModel):
    bucket: str
    critical: int
    high: int
    medium: int
    low: int
    informational: int
    total: int


class AlertDashboardResponse(BaseModel):
    total_alerts: int
    open_alerts: int
    critical_alerts: int
    high_alerts: int
    resolved_alerts: int
    by_severity: dict[str, int]
    by_status: dict[str, int]
    top_rules: list[TopRuleItem]
    trends: list[AlertTrendBucket]
    recent_alerts: list[AlertSummaryResponse]


class UpdateAlertStatusRequest(BaseModel):
    status: str = Field(min_length=2, max_length=32)
    reason: str = Field(default="", max_length=240)


class AssignAlertRequest(BaseModel):
    user_id: str | None = Field(default=None, max_length=36)


class AddAlertNoteRequest(BaseModel):
    content: str = Field(min_length=1, max_length=4000)


class AssignableUserResponse(BaseModel):
    id: str
    email: str
    full_name: str


def _to_summary(row: SecurityAlert) -> AlertSummaryResponse:
    return AlertSummaryResponse(
        id=row.id,
        alert_code=row.alert_code,
        tenant_id=row.tenant_id,
        rule_id=row.rule_id,
        rule_code=row.rule_code,
        rule_name=row.rule_name,
        title=row.title,
        description=row.description,
        severity=row.severity,
        status=row.status,
        category=row.category,
        source=row.source,
        source_ip=row.source_ip,
        hostname=row.hostname,
        username=row.username,
        asset_reference=row.asset_reference,
        mitre_technique=row.mitre_technique,
        remediation=row.remediation,
        event_count=row.event_count,
        is_synthetic=row.is_synthetic,
        assigned_to_user_id=row.assigned_to_user_id,
        assigned_to_email=row.assigned_to_email,
        first_seen_at=row.first_seen_at.isoformat(),
        last_seen_at=row.last_seen_at.isoformat(),
        detected_at=row.detected_at.isoformat(),
        acknowledged_at=row.acknowledged_at.isoformat() if row.acknowledged_at else None,
        resolved_at=row.resolved_at.isoformat() if row.resolved_at else None,
        created_at=row.created_at.isoformat(),
        updated_at=row.updated_at.isoformat(),
    )


@router.get("/dashboard", response_model=AlertDashboardResponse, summary="Aggregated tenant alert dashboard metrics")
def alert_dashboard(
    days: int = Query(default=7, ge=1, le=30),
    ctx: AuthContext = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> AlertDashboardResponse:
    data: dict[str, Any] = get_alert_dashboard_summary(db, tenant_id=ctx.tenant.id, days=days)
    return AlertDashboardResponse(
        total_alerts=data["total_alerts"],
        open_alerts=data["open_alerts"],
        critical_alerts=data["critical_alerts"],
        high_alerts=data["high_alerts"],
        resolved_alerts=data["resolved_alerts"],
        by_severity=data["by_severity"],
        by_status=data["by_status"],
        top_rules=[TopRuleItem(**r) for r in data["top_rules"]],
        trends=[AlertTrendBucket(**b) for b in data["trends"]],
        recent_alerts=[_to_summary(a) for a in data["recent_alerts"]],
    )


@router.get("/assignable-users", response_model=list[AssignableUserResponse], summary="List active tenant users for alert assignment")
def assignable_users(
    ctx: AuthContext = Depends(require_permission("alerts:assign")),
    db: Session = Depends(get_db),
) -> list[AssignableUserResponse]:
    users = list_assignable_users(db, tenant_id=ctx.tenant.id)
    return [AssignableUserResponse(id=u.id, email=u.email, full_name=u.full_name) for u in users]


@router.get("", response_model=AlertListResponse, summary="List tenant-scoped security alerts")
def get_alerts(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    severity: str | None = Query(default=None, max_length=24),
    status_filter: str | None = Query(default=None, alias="status", max_length=32),
    assigned_to: str | None = Query(default=None, max_length=64),
    rule_id: str | None = Query(default=None, max_length=64),
    search: str | None = Query(default=None, max_length=120),
    since_hours: int | None = Query(default=None, ge=1, le=720),
    sort_by: str = Query(default="detected_at", max_length=32),
    sort_dir: str = Query(default="desc", max_length=4),
    ctx: AuthContext = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> AlertListResponse:
    rows, total = list_alerts(
        db,
        tenant_id=ctx.tenant.id,
        page=page,
        page_size=page_size,
        severity=severity,
        status=status_filter,
        assigned_to=assigned_to,
        rule_id=rule_id,
        search=search,
        since_hours=since_hours,
        sort_by=sort_by,
        sort_dir=sort_dir,
    )
    return AlertListResponse(
        items=[_to_summary(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/{alert_ref}", response_model=AlertDetailResponse, summary="Get tenant-scoped alert details with events, notes, and history")
def get_alert(
    alert_ref: str,
    ctx: AuthContext = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> AlertDetailResponse:
    alert = get_alert_detail(db, tenant_id=ctx.tenant.id, alert_ref=alert_ref)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    base = _to_summary(alert)
    related_events = sorted(
        (
            AlertLinkedEventResponse(
                id=ae.security_event.id,
                event_id=ae.security_event.event_id,
                event_category=ae.security_event.event_category,
                event_type=ae.security_event.event_type,
                severity=ae.security_event.severity,
                source=ae.security_event.source,
                source_ip=ae.security_event.source_ip,
                hostname=ae.security_event.hostname,
                username=ae.security_event.username,
                event_timestamp=ae.security_event.event_timestamp.isoformat(),
                is_synthetic=ae.security_event.is_synthetic,
            )
            for ae in alert.alert_events
        ),
        key=lambda e: e.event_timestamp,
        reverse=True,
    )
    notes = sorted(
        (
            AlertNoteResponse(
                id=n.id,
                author_email=n.author_email,
                author_name=n.author_name,
                content=n.content,
                created_at=n.created_at.isoformat(),
            )
            for n in alert.notes
        ),
        key=lambda n: n.created_at,
        reverse=True,
    )
    history = sorted(
        (
            AlertHistoryResponse(
                id=h.id,
                actor_email=h.actor_email,
                action=h.action,
                from_value=h.from_value,
                to_value=h.to_value,
                detail=h.detail,
                created_at=h.created_at.isoformat(),
            )
            for h in alert.history
        ),
        key=lambda h: h.created_at,
        reverse=True,
    )
    return AlertDetailResponse(
        **base.model_dump(),
        related_events=related_events,
        notes=notes,
        history=history,
    )


@router.post("/{alert_ref}/status", response_model=AlertSummaryResponse, summary="Transition alert status")
def change_status(
    alert_ref: str,
    payload: UpdateAlertStatusRequest,
    ctx: AuthContext = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> AlertSummaryResponse:
    alert = get_alert_detail(db, tenant_id=ctx.tenant.id, alert_ref=alert_ref)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    prev_status = alert.status
    ok, err = update_alert_status(
        db,
        alert=alert,
        new_status=payload.status,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        reason=payload.reason,
    )
    if not ok:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err or "Invalid status transition")
    record_audit_event(
        db,
        action="alert.status_changed",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="alert",
        target_id=alert.alert_code,
        detail=f"{prev_status} -> {alert.status}",
    )
    return _to_summary(alert)


@router.post("/{alert_ref}/assign", response_model=AlertSummaryResponse, summary="Assign or unassign an alert to a tenant user")
def assign_alert_endpoint(
    alert_ref: str,
    payload: AssignAlertRequest,
    ctx: AuthContext = Depends(require_permission("alerts:assign")),
    db: Session = Depends(get_db),
) -> AlertSummaryResponse:
    alert = get_alert_detail(db, tenant_id=ctx.tenant.id, alert_ref=alert_ref)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    ok, err = assign_alert(
        db,
        alert=alert,
        assignee_user_id=payload.user_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
    )
    if not ok:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err or "Assignment failed")
    record_audit_event(
        db,
        action="alert.assigned" if alert.assigned_to_user_id else "alert.unassigned",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="alert",
        target_id=alert.alert_code,
        detail=f"Assigned to {alert.assigned_to_email}" if alert.assigned_to_email else "Unassigned",
    )
    return _to_summary(alert)


@router.post("/{alert_ref}/notes", response_model=AlertNoteResponse, status_code=status.HTTP_201_CREATED, summary="Add an investigation note to an alert")
def add_note_endpoint(
    alert_ref: str,
    payload: AddAlertNoteRequest,
    ctx: AuthContext = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> AlertNoteResponse:
    alert = get_alert_detail(db, tenant_id=ctx.tenant.id, alert_ref=alert_ref)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    note = add_alert_note(
        db,
        alert=alert,
        author_user_id=ctx.user.id,
        author_email=ctx.user.email,
        author_name=ctx.user.full_name,
        content=payload.content,
    )
    record_audit_event(
        db,
        action="alert.note_added",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="alert",
        target_id=alert.alert_code,
        detail="Investigation note added",
    )
    return AlertNoteResponse(
        id=note.id,
        author_email=note.author_email,
        author_name=note.author_name,
        content=note.content,
        created_at=note.created_at.isoformat(),
    )
