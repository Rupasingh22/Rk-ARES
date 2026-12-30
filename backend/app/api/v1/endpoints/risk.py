"""Phase 6 deterministic risk scoring API endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.session import get_db
from app.services.alerts import get_alert_detail
from app.services.audit import record_audit_event
from app.services.risk import (
    calculate_alert_risk_score,
    get_alert_risk_history,
    get_alert_risk_score,
    get_risk_overview,
    recalculate_all_tenant_risk_scores,
)

router = APIRouter(prefix="/risk", tags=["risk"])


class RiskFactorItem(BaseModel):
    factor: str
    max_points: int
    contribution: int
    explanation: str


class RiskScoreResponse(BaseModel):
    alert_id: str
    score: int
    risk_level: str
    ti_match_count: int
    ai_confidence_score: int | None
    factors: list[RiskFactorItem]
    calculated_at: str


class RiskHistoryItem(BaseModel):
    id: str
    score: int
    risk_level: str
    reason: str
    factors: list[RiskFactorItem]
    calculated_at: str


class AlertRiskDetailResponse(BaseModel):
    current: RiskScoreResponse | None
    history: list[RiskHistoryItem]


class HighestRiskAlertItem(BaseModel):
    alert_id: str
    alert_code: str
    title: str
    severity: str
    status: str
    score: int
    risk_level: str
    ti_match_count: int
    ai_confidence_score: int | None
    factors: list[RiskFactorItem]
    calculated_at: str


class RiskTrendBucket(BaseModel):
    bucket: str
    average_score: float
    count: int


class RiskOverviewResponse(BaseModel):
    scored_alerts: int
    average_score: float
    distribution: dict[str, int]
    highest_risk_alerts: list[HighestRiskAlertItem]
    trends: list[RiskTrendBucket]


class RecalculateAllResponse(BaseModel):
    alerts_scored: int


@router.get("/overview", response_model=RiskOverviewResponse, summary="Tenant risk overview and trends")
def risk_overview(
    days: int = Query(default=7, ge=1, le=30),
    ctx: AuthContext = Depends(require_permission("risk:read")),
    db: Session = Depends(get_db),
) -> RiskOverviewResponse:
    data: dict[str, Any] = get_risk_overview(db, tenant_id=ctx.tenant.id, days=days)
    return RiskOverviewResponse(**data)


@router.post("/recalculate", response_model=RecalculateAllResponse, summary="Recalculate deterministic risk scores for all tenant alerts")
def recalc_all(
    ctx: AuthContext = Depends(require_permission("risk:recalculate")),
    db: Session = Depends(get_db),
) -> RecalculateAllResponse:
    count = recalculate_all_tenant_risk_scores(
        db,
        tenant_id=ctx.tenant.id,
        triggered_by_user_id=ctx.user.id,
        reason="manual_bulk_recalculation",
    )
    record_audit_event(
        db,
        action="risk.bulk_recalculated",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="risk_scores",
        detail=f"Recalculated risk scores for {count} alert(s)",
    )
    return RecalculateAllResponse(alerts_scored=count)


@router.get("/alerts/{alert_ref}", response_model=AlertRiskDetailResponse, summary="Get risk score and calculation history for an alert")
def get_alert_risk(
    alert_ref: str,
    ctx: AuthContext = Depends(require_permission("risk:read")),
    db: Session = Depends(get_db),
) -> AlertRiskDetailResponse:
    alert = get_alert_detail(db, tenant_id=ctx.tenant.id, alert_ref=alert_ref)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    current = get_alert_risk_score(db, tenant_id=ctx.tenant.id, alert_id=alert.id)
    history = get_alert_risk_history(db, tenant_id=ctx.tenant.id, alert_id=alert.id)
    return AlertRiskDetailResponse(
        current=(
            RiskScoreResponse(
                alert_id=current.alert_id,
                score=current.score,
                risk_level=current.risk_level,
                ti_match_count=current.ti_match_count,
                ai_confidence_score=current.ai_confidence_score,
                factors=[RiskFactorItem(**f) for f in current.factors],  # type: ignore[arg-type]
                calculated_at=current.calculated_at.isoformat(),
            )
            if current
            else None
        ),
        history=[
            RiskHistoryItem(
                id=h.id,
                score=h.score,
                risk_level=h.risk_level,
                reason=h.reason,
                factors=[RiskFactorItem(**f) for f in h.factors],  # type: ignore[arg-type]
                calculated_at=h.calculated_at.isoformat(),
            )
            for h in history
        ],
    )


@router.post("/alerts/{alert_ref}/recalculate", response_model=RiskScoreResponse, summary="Recalculate deterministic risk score for one alert")
def recalc_one(
    alert_ref: str,
    ctx: AuthContext = Depends(require_permission("risk:recalculate")),
    db: Session = Depends(get_db),
) -> RiskScoreResponse:
    alert = get_alert_detail(db, tenant_id=ctx.tenant.id, alert_ref=alert_ref)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    row = calculate_alert_risk_score(
        db,
        alert=alert,
        reason="manual_recalculation",
        triggered_by_user_id=ctx.user.id,
    )
    record_audit_event(
        db,
        action="risk.alert_recalculated",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="alert",
        target_id=alert.alert_code,
        detail=f"score={row.score} level={row.risk_level}",
    )
    return RiskScoreResponse(
        alert_id=row.alert_id,
        score=row.score,
        risk_level=row.risk_level,
        ti_match_count=row.ti_match_count,
        ai_confidence_score=row.ai_confidence_score,
        factors=[RiskFactorItem(**f) for f in row.factors],  # type: ignore[arg-type]
        calculated_at=row.calculated_at.isoformat(),
    )
