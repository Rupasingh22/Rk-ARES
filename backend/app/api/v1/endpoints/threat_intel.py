"""Phase 6 Threat Intelligence Indicator API endpoints."""

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.models import ThreatIndicator
from app.db.session import get_db
from app.services.audit import record_audit_event
from app.services.threat_intel import (
    VALID_INDICATOR_TYPES,
    VALID_SEVERITIES,
    correlate_indicator_across_tenant,
    create_indicator,
    delete_indicator,
    get_indicator,
    get_indicator_correlations,
    get_indicator_match_counts,
    get_indicator_summary,
    list_indicators,
    update_indicator,
)

router = APIRouter(prefix="/threat-intelligence", tags=["threat-intelligence"])


class CreateIndicatorRequest(BaseModel):
    indicator_type: str
    value: str = Field(min_length=2, max_length=512)
    threat_category: str = Field(min_length=2, max_length=64)
    severity: str
    confidence: int = Field(default=60, ge=0, le=100)
    source: str = Field(default="Manual Entry", min_length=2, max_length=120)
    description: str = Field(default="", max_length=2000)
    is_active: bool = True
    expires_at: datetime | None = None

    @field_validator("indicator_type")
    @classmethod
    def check_type(cls, v: str) -> str:
        norm = v.strip().lower()
        if norm not in VALID_INDICATOR_TYPES:
            raise ValueError(f"indicator_type must be one of: {', '.join(VALID_INDICATOR_TYPES)}")
        return norm

    @field_validator("severity")
    @classmethod
    def check_sev(cls, v: str) -> str:
        norm = v.strip().lower()
        if norm not in VALID_SEVERITIES:
            raise ValueError(f"severity must be one of: {', '.join(VALID_SEVERITIES)}")
        return norm


class UpdateIndicatorRequest(BaseModel):
    threat_category: str | None = Field(default=None, min_length=2, max_length=64)
    severity: str | None = None
    confidence: int | None = Field(default=None, ge=0, le=100)
    source: str | None = Field(default=None, min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    is_active: bool | None = None
    expires_at: datetime | None = None

    @field_validator("severity")
    @classmethod
    def check_sev(cls, v: str | None) -> str | None:
        if v is None:
            return None
        norm = v.strip().lower()
        if norm not in VALID_SEVERITIES:
            raise ValueError(f"severity must be one of: {', '.join(VALID_SEVERITIES)}")
        return norm


class IndicatorResponse(BaseModel):
    id: str
    tenant_id: str
    indicator_type: str
    value: str
    threat_category: str
    severity: str
    confidence: int
    source: str
    description: str
    is_active: bool
    first_seen_at: str
    last_seen_at: str
    expires_at: str | None
    alert_match_count: int
    event_match_count: int
    created_at: str
    updated_at: str


class IndicatorListResponse(BaseModel):
    items: list[IndicatorResponse]
    total: int
    page: int
    page_size: int


class IndicatorSummaryResponse(BaseModel):
    total_indicators: int
    active_indicators: int
    by_type: dict[str, int]
    by_severity: dict[str, int]
    total_alert_matches: int
    total_event_matches: int
    external_provider: str
    external_provider_configured: bool


class CorrelatedAlertItem(BaseModel):
    alert_id: str
    alert_code: str
    title: str
    severity: str
    status: str
    matched_field: str
    matched_value: str


class CorrelatedEventItem(BaseModel):
    id: str
    event_id: str
    event_category: str
    event_type: str
    severity: str
    source_ip: str | None
    matched_field: str
    matched_value: str


class IndicatorCorrelationResponse(BaseModel):
    indicator: IndicatorResponse
    related_alerts: list[CorrelatedAlertItem]
    related_events: list[CorrelatedEventItem]


class CorrelateResultResponse(BaseModel):
    new_alert_matches: int
    new_event_matches: int


def _to_response(ind: ThreatIndicator, alert_cnt: int = 0, evt_cnt: int = 0) -> IndicatorResponse:
    return IndicatorResponse(
        id=ind.id,
        tenant_id=ind.tenant_id,
        indicator_type=ind.indicator_type,
        value=ind.value,
        threat_category=ind.threat_category,
        severity=ind.severity,
        confidence=ind.confidence,
        source=ind.source,
        description=ind.description,
        is_active=ind.is_active,
        first_seen_at=ind.first_seen_at.isoformat(),
        last_seen_at=ind.last_seen_at.isoformat(),
        expires_at=ind.expires_at.isoformat() if ind.expires_at else None,
        alert_match_count=alert_cnt,
        event_match_count=evt_cnt,
        created_at=ind.created_at.isoformat(),
        updated_at=ind.updated_at.isoformat(),
    )


@router.get("/summary", response_model=IndicatorSummaryResponse, summary="Threat intelligence summary metrics")
def summary_endpoint(
    ctx: AuthContext = Depends(require_permission("intelligence:read")),
    db: Session = Depends(get_db),
) -> IndicatorSummaryResponse:
    data: dict[str, Any] = get_indicator_summary(db, tenant_id=ctx.tenant.id)
    return IndicatorSummaryResponse(**data)


@router.get("/indicators", response_model=IndicatorListResponse, summary="List tenant threat indicators")
def get_indicators(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    indicator_type: str | None = Query(default=None, max_length=24),
    severity: str | None = Query(default=None, max_length=24),
    threat_category: str | None = Query(default=None, max_length=64),
    is_active: bool | None = Query(default=None),
    search: str | None = Query(default=None, max_length=120),
    ctx: AuthContext = Depends(require_permission("intelligence:read")),
    db: Session = Depends(get_db),
) -> IndicatorListResponse:
    rows, total = list_indicators(
        db,
        tenant_id=ctx.tenant.id,
        indicator_type=indicator_type,
        severity=severity,
        threat_category=threat_category,
        is_active=is_active,
        search=search,
        page=page,
        page_size=page_size,
    )
    a_counts, e_counts = get_indicator_match_counts(db, tenant_id=ctx.tenant.id)
    return IndicatorListResponse(
        items=[_to_response(r, a_counts.get(r.id, 0), e_counts.get(r.id, 0)) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/indicators/{indicator_id}", response_model=IndicatorCorrelationResponse, summary="Get threat indicator with correlated alerts and events")
def get_indicator_detail(
    indicator_id: str,
    ctx: AuthContext = Depends(require_permission("intelligence:read")),
    db: Session = Depends(get_db),
) -> IndicatorCorrelationResponse:
    ind = get_indicator(db, tenant_id=ctx.tenant.id, indicator_id=indicator_id)
    if ind is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat indicator not found")
    a_matches, e_matches = get_indicator_correlations(db, tenant_id=ctx.tenant.id, indicator_id=ind.id)
    return IndicatorCorrelationResponse(
        indicator=_to_response(ind, len(a_matches), len(e_matches)),
        related_alerts=[
            CorrelatedAlertItem(
                alert_id=m.alert.id,
                alert_code=m.alert.alert_code,
                title=m.alert.title,
                severity=m.alert.severity,
                status=m.alert.status,
                matched_field=m.matched_field,
                matched_value=m.matched_value,
            )
            for m in a_matches
            if m.alert is not None
        ],
        related_events=[
            CorrelatedEventItem(
                id=m.security_event.id,
                event_id=m.security_event.event_id,
                event_category=m.security_event.event_category,
                event_type=m.security_event.event_type,
                severity=m.security_event.severity,
                source_ip=m.security_event.source_ip,
                matched_field=m.matched_field,
                matched_value=m.matched_value,
            )
            for m in e_matches
            if m.security_event is not None
        ],
    )


@router.post("/indicators", response_model=IndicatorResponse, status_code=status.HTTP_201_CREATED, summary="Create a tenant threat indicator and correlate")
def create_indicator_endpoint(
    payload: CreateIndicatorRequest,
    ctx: AuthContext = Depends(require_permission("intelligence:write")),
    db: Session = Depends(get_db),
) -> IndicatorResponse:
    try:
        ind = create_indicator(
            db,
            tenant_id=ctx.tenant.id,
            actor_user_id=ctx.user.id,
            indicator_type=payload.indicator_type,
            value=payload.value,
            threat_category=payload.threat_category,
            severity=payload.severity,
            confidence=payload.confidence,
            source=payload.source,
            description=payload.description,
            is_active=payload.is_active,
            expires_at=payload.expires_at,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Threat indicator already exists in your organization",
        )

    a_new, e_new = correlate_indicator_across_tenant(db, tenant_id=ctx.tenant.id, indicator=ind)
    record_audit_event(
        db,
        action="threat_intel.indicator_created",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="threat_indicator",
        target_id=ind.id,
        detail=f"{ind.indicator_type}:{ind.value} ({ind.severity}) matches alerts={a_new} events={e_new}",
    )
    return _to_response(ind, a_new, e_new)


@router.put("/indicators/{indicator_id}", response_model=IndicatorResponse, summary="Update a tenant threat indicator")
def update_indicator_endpoint(
    indicator_id: str,
    payload: UpdateIndicatorRequest,
    ctx: AuthContext = Depends(require_permission("intelligence:write")),
    db: Session = Depends(get_db),
) -> IndicatorResponse:
    ind = get_indicator(db, tenant_id=ctx.tenant.id, indicator_id=indicator_id)
    if ind is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat indicator not found")
    updated = update_indicator(
        db,
        indicator=ind,
        actor_user_id=ctx.user.id,
        updates=payload.model_dump(exclude_unset=True),
    )
    a_counts, e_counts = get_indicator_match_counts(db, tenant_id=ctx.tenant.id)
    record_audit_event(
        db,
        action="threat_intel.indicator_updated",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="threat_indicator",
        target_id=updated.id,
        detail=f"Updated {updated.indicator_type}:{updated.value} (active={updated.is_active})",
    )
    return _to_response(updated, a_counts.get(updated.id, 0), e_counts.get(updated.id, 0))


@router.post("/indicators/{indicator_id}/correlate", response_model=CorrelateResultResponse, summary="Re-run tenant correlation for a threat indicator")
def correlate_endpoint(
    indicator_id: str,
    ctx: AuthContext = Depends(require_permission("intelligence:write")),
    db: Session = Depends(get_db),
) -> CorrelateResultResponse:
    ind = get_indicator(db, tenant_id=ctx.tenant.id, indicator_id=indicator_id)
    if ind is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat indicator not found")
    a_new, e_new = correlate_indicator_across_tenant(db, tenant_id=ctx.tenant.id, indicator=ind)
    record_audit_event(
        db,
        action="threat_intel.indicator_correlated",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="threat_indicator",
        target_id=ind.id,
        detail=f"new_alerts={a_new} new_events={e_new}",
    )
    return CorrelateResultResponse(new_alert_matches=a_new, new_event_matches=e_new)


@router.delete("/indicators/{indicator_id}", summary="Delete a tenant threat indicator")
def delete_indicator_endpoint(
    indicator_id: str,
    ctx: AuthContext = Depends(require_permission("intelligence:delete")),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    ind = get_indicator(db, tenant_id=ctx.tenant.id, indicator_id=indicator_id)
    if ind is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat indicator not found")
    label = f"{ind.indicator_type}:{ind.value}"
    delete_indicator(db, indicator=ind)
    record_audit_event(
        db,
        action="threat_intel.indicator_deleted",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="threat_indicator",
        target_id=indicator_id,
        detail=f"Deleted {label}",
    )
    return {"status": "deleted", "indicator_id": indicator_id}
