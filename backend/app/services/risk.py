"""Phase 6 deterministic, explainable risk scoring engine (0-100)."""

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.db.models import (
    AlertIndicatorMatch,
    DetectionRule,
    RiskScore,
    RiskScoreHistory,
    SecurityAlert,
)

SEVERITY_SCORES: dict[str, int] = {
    "critical": 40,
    "high": 30,
    "medium": 18,
    "low": 10,
    "informational": 4,
}

RULE_TYPE_SCORES: dict[str, int] = {
    "sequence": 15,
    "threshold": 12,
    "single_event": 8,
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def classify_risk_level(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 55:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


def calculate_alert_risk_score(
    db: Session,
    *,
    alert: SecurityAlert,
    reason: str = "recalculation",
    triggered_by_user_id: str | None = None,
    ai_confidence_score: int | None = None,
) -> RiskScore:
    """Compute a deterministic 0-100 risk score with explainable factors and persist history."""
    factors: list[dict[str, object]] = []
    total_score = 0

    # 1. Alert severity (0-40)
    sev_points = SEVERITY_SCORES.get(alert.severity.lower(), 4)
    total_score += sev_points
    factors.append(
        {
            "factor": "alert_severity",
            "max_points": 40,
            "contribution": sev_points,
            "explanation": f"Alert severity is '{alert.severity}'.",
        }
    )

    # 2. Detection rule confidence / correlation type (0-15)
    rule_type = "single_event"
    if alert.rule_id:
        rule = db.scalar(
            select(DetectionRule).where(
                DetectionRule.tenant_id == alert.tenant_id,
                DetectionRule.id == alert.rule_id,
            )
        )
        if rule is not None:
            rule_type = rule.rule_type.lower()
    det_points = RULE_TYPE_SCORES.get(rule_type, 8)
    total_score += det_points
    factors.append(
        {
            "factor": "detection_confidence",
            "max_points": 15,
            "contribution": det_points,
            "explanation": f"Matched by a deterministic '{rule_type}' detection rule.",
        }
    )

    # 3. Threat Intelligence indicator matches (0-25)
    ti_matches = list(
        db.scalars(
            select(AlertIndicatorMatch)
            .options(joinedload(AlertIndicatorMatch.indicator))
            .where(
                AlertIndicatorMatch.tenant_id == alert.tenant_id,
                AlertIndicatorMatch.alert_id == alert.id,
            )
        )
    )
    ti_match_count = len(ti_matches)
    if ti_match_count > 0:
        max_conf = max(m.indicator.confidence for m in ti_matches if m.indicator)
        base_ti = round(15 * (max_conf / 100.0))
        extra_ti = min(10, (ti_match_count - 1) * 5)
        ti_points = min(25, base_ti + extra_ti)
        ti_explanation = f"{ti_match_count} threat indicator match(es) with peak confidence {max_conf}%."
    else:
        ti_points = 0
        ti_explanation = "No matching active threat intelligence indicators."
    total_score += ti_points
    factors.append(
        {
            "factor": "threat_intel_matches",
            "max_points": 25,
            "contribution": ti_points,
            "explanation": ti_explanation,
        }
    )

    # 4. Event frequency (0-10)
    freq_points = min(10, max(1, alert.event_count) * 2)
    total_score += freq_points
    factors.append(
        {
            "factor": "event_frequency",
            "max_points": 10,
            "contribution": freq_points,
            "explanation": f"{alert.event_count} normalized event(s) correlated into this alert.",
        }
    )

    # 5. Historical recurrence in the last 30 days (0-10)
    cutoff = _utcnow() - timedelta(days=30)
    recurrence_conds = []
    if alert.rule_code:
        recurrence_conds.append(SecurityAlert.rule_code == alert.rule_code)
    if alert.source_ip:
        recurrence_conds.append(SecurityAlert.source_ip == alert.source_ip)
    if alert.username:
        recurrence_conds.append(SecurityAlert.username == alert.username)

    recurrence_count = 0
    if recurrence_conds:
        recurrence_count = db.scalar(
            select(func.count(SecurityAlert.id)).where(
                SecurityAlert.tenant_id == alert.tenant_id,
                SecurityAlert.id != alert.id,
                SecurityAlert.detected_at >= cutoff,
                or_(*recurrence_conds),
            )
        ) or 0
    rec_points = min(10, recurrence_count * 3)
    total_score += rec_points
    factors.append(
        {
            "factor": "historical_recurrence",
            "max_points": 10,
            "contribution": rec_points,
            "explanation": f"{recurrence_count} related alert(s) observed in the past 30 days.",
        }
    )

    final_score = max(0, min(100, int(total_score)))
    level = classify_risk_level(final_score)
    now = _utcnow()

    existing = db.scalar(
        select(RiskScore).where(
            RiskScore.tenant_id == alert.tenant_id,
            RiskScore.alert_id == alert.id,
        )
    )
    if existing is None:
        existing = RiskScore(
            tenant_id=alert.tenant_id,
            alert_id=alert.id,
            score=final_score,
            risk_level=level,
            factors=factors,
            ti_match_count=ti_match_count,
            ai_confidence_score=ai_confidence_score,
            calculated_at=now,
            updated_at=now,
        )
    else:
        existing.score = final_score
        existing.risk_level = level
        existing.factors = factors
        existing.ti_match_count = ti_match_count
        if ai_confidence_score is not None:
            existing.ai_confidence_score = ai_confidence_score
        existing.calculated_at = now
        existing.updated_at = now

    db.add(existing)
    db.add(
        RiskScoreHistory(
            tenant_id=alert.tenant_id,
            alert_id=alert.id,
            score=final_score,
            risk_level=level,
            factors=factors,
            reason=reason[:160],
            triggered_by_user_id=triggered_by_user_id,
            calculated_at=now,
        )
    )
    db.commit()
    db.refresh(existing)
    return existing


def recalculate_all_tenant_risk_scores(
    db: Session,
    *,
    tenant_id: str,
    triggered_by_user_id: str | None = None,
    reason: str = "bulk_recalculation",
) -> int:
    alerts = list(db.scalars(select(SecurityAlert).where(SecurityAlert.tenant_id == tenant_id)))
    for alert in alerts:
        calculate_alert_risk_score(
            db,
            alert=alert,
            reason=reason,
            triggered_by_user_id=triggered_by_user_id,
        )
    return len(alerts)


def get_alert_risk_score(
    db: Session,
    *,
    tenant_id: str,
    alert_id: str,
) -> RiskScore | None:
    return db.scalar(
        select(RiskScore).where(
            RiskScore.tenant_id == tenant_id,
            RiskScore.alert_id == alert_id,
        )
    )


def get_alert_risk_history(
    db: Session,
    *,
    tenant_id: str,
    alert_id: str,
    limit: int = 20,
) -> list[RiskScoreHistory]:
    return list(
        db.scalars(
            select(RiskScoreHistory)
            .where(
                RiskScoreHistory.tenant_id == tenant_id,
                RiskScoreHistory.alert_id == alert_id,
            )
            .order_by(RiskScoreHistory.calculated_at.desc())
            .limit(max(1, min(100, limit)))
        )
    )


def get_risk_overview(
    db: Session,
    *,
    tenant_id: str,
    days: int = 7,
) -> dict[str, Any]:
    rows = list(
        db.scalars(
            select(RiskScore)
            .options(joinedload(RiskScore.alert))
            .where(RiskScore.tenant_id == tenant_id)
            .order_by(RiskScore.score.desc())
        )
    )
    total = len(rows)
    avg_score = round(sum(r.score for r in rows) / total, 1) if total > 0 else 0.0
    distribution = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for r in rows:
        lvl = r.risk_level if r.risk_level in distribution else "low"
        distribution[lvl] += 1

    highest_risk = [
        {
            "alert_id": r.alert.id,
            "alert_code": r.alert.alert_code,
            "title": r.alert.title,
            "severity": r.alert.severity,
            "status": r.alert.status,
            "score": r.score,
            "risk_level": r.risk_level,
            "ti_match_count": r.ti_match_count,
            "ai_confidence_score": r.ai_confidence_score,
            "factors": r.factors,
            "calculated_at": r.calculated_at.isoformat(),
        }
        for r in rows[:10]
        if r.alert is not None
    ]

    window_days = max(1, min(30, days))
    now = _utcnow()
    cutoff = (now - timedelta(days=window_days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    history_rows = list(
        db.scalars(
            select(RiskScoreHistory).where(
                RiskScoreHistory.tenant_id == tenant_id,
                RiskScoreHistory.calculated_at >= cutoff,
            )
        )
    )
    buckets: dict[str, list[int]] = {}
    for offset in range(window_days):
        day = (cutoff + timedelta(days=offset)).strftime("%Y-%m-%d")
        buckets[day] = []
    for h in history_rows:
        dt = h.calculated_at
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        key = dt.astimezone(timezone.utc).strftime("%Y-%m-%d")
        if key in buckets:
            buckets[key].append(h.score)

    trends = [
        {
            "bucket": day,
            "average_score": round(sum(scores) / len(scores), 1) if scores else 0.0,
            "count": len(scores),
        }
        for day, scores in buckets.items()
    ]

    return {
        "scored_alerts": total,
        "average_score": avg_score,
        "distribution": distribution,
        "highest_risk_alerts": highest_risk,
        "trends": trends,
    }
