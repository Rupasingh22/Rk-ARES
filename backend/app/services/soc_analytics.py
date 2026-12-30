"""Phase 8 SOC Command Center & Detection Analytics services.

All metrics are computed strictly from real database records with tenant
isolation. When insufficient data exists, values are returned as ``0`` or
``None`` so the frontend can display proper empty states rather than fabricated
numbers.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import (
    AIAnalysis,
    AlertIndicatorMatch,
    ApprovalRequest,
    DetectionRule,
    DetectionRun,
    IncidentAlert,
    ResponseAction,
    RiskScore,
    SecurityAlert,
    SecurityEntity,
    SecurityEvent,
    SecurityIncident,
    SoarPlaybook,
    ThreatIndicator,
)

TIME_RANGE_DELTAS: dict[str, timedelta] = {
    "1h": timedelta(hours=1),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}

MAX_CUSTOM_RANGE_DAYS = 90

ACTIVE_ALERT_STATUSES = ("new", "triaging", "investigating", "in_progress", "escalated")
OPEN_INCIDENT_STATUSES = ("new", "investigating", "contained", "eradicating", "recovering")
RESOLVED_ALERT_STATUSES = ("resolved", "closed")

KPI_METHODOLOGY: list[dict[str, str]] = [
    {
        "kpi": "total_events",
        "label": "Total Security Events",
        "formula": "COUNT(security_events) within tenant and selected time window (by event_timestamp).",
        "type": "measured",
    },
    {
        "kpi": "active_alerts",
        "label": "Active Security Alerts",
        "formula": "COUNT(security_alerts) where status IN ('new','triaging','investigating','in_progress','escalated').",
        "type": "measured",
    },
    {
        "kpi": "mttd_minutes",
        "label": "Mean Time to Detect (MTTD)",
        "formula": "AVG(detected_at - first_seen_at) in minutes for alerts in window with detected_at >= first_seen_at.",
        "type": "measured",
    },
    {
        "kpi": "mttr_minutes",
        "label": "Mean Time to Respond (MTTR)",
        "formula": "AVG(acknowledged_at - detected_at) in minutes for acknowledged alerts in window.",
        "type": "measured",
    },
    {
        "kpi": "mttr_resolve_minutes",
        "label": "Mean Time to Resolve",
        "formula": "AVG(resolved_at - detected_at) in minutes for resolved alerts in window.",
        "type": "measured",
    },
    {
        "kpi": "alert_to_incident_rate",
        "label": "Alert-to-Incident Conversion Rate",
        "formula": "(DISTINCT incident_alerts.alert_id / total alerts in window) * 100.",
        "type": "measured",
    },
    {
        "kpi": "response_success_rate",
        "label": "Response Execution Success Rate",
        "formula": "(COUNT(response_actions.status IN ('executed','succeeded','completed')) / COUNT(completed/failed actions)) * 100.",
        "type": "measured",
    },
]


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def resolve_time_window(
    *,
    time_range: str = "7d",
    start: datetime | None = None,
    end: datetime | None = None,
) -> tuple[datetime, datetime, str]:
    now = datetime.now(timezone.utc)
    if start is not None and end is not None:
        s = _ensure_utc(start)
        e = _ensure_utc(end)
        if e < s:
            s, e = e, s
        if (e - s) > timedelta(days=MAX_CUSTOM_RANGE_DAYS):
            s = e - timedelta(days=MAX_CUSTOM_RANGE_DAYS)
        return s, e, "custom"
    delta = TIME_RANGE_DELTAS.get(time_range, TIME_RANGE_DELTAS["7d"])
    label = time_range if time_range in TIME_RANGE_DELTAS else "7d"
    return now - delta, now, label


def _bucket_iso(dt: datetime, total_span: timedelta) -> str:
    dt_utc = _ensure_utc(dt)
    if total_span <= timedelta(hours=2):
        return dt_utc.strftime("%Y-%m-%d %H:%M")
    if total_span <= timedelta(days=2):
        return dt_utc.strftime("%Y-%m-%d %H:00")
    return dt_utc.strftime("%Y-%m-%d")


def _avg_diff_minutes(pairs: list[tuple[datetime | None, datetime | None]]) -> float | None:
    diffs: list[float] = []
    for start_dt, end_dt in pairs:
        if start_dt is None or end_dt is None:
            continue
        s = _ensure_utc(start_dt)
        e = _ensure_utc(end_dt)
        if e >= s:
            diffs.append((e - s).total_seconds() / 60.0)
    if not diffs:
        return None
    return round(sum(diffs) / len(diffs), 2)


def get_soc_summary(
    db: Session,
    *,
    tenant_id: str,
    time_range: str = "7d",
    start: datetime | None = None,
    end: datetime | None = None,
) -> dict[str, object]:
    """Compute SOC Command Center KPIs, distributions, and trends from real DB records."""
    win_start, win_end, resolved_range = resolve_time_window(
        time_range=time_range, start=start, end=end
    )
    span = win_end - win_start

    # Core counts
    total_events = int(
        db.scalar(
            select(func.count(SecurityEvent.id)).where(
                SecurityEvent.tenant_id == tenant_id,
                SecurityEvent.event_timestamp >= win_start,
                SecurityEvent.event_timestamp <= win_end,
            )
        )
        or 0
    )

    alerts_in_window = list(
        db.scalars(
            select(SecurityAlert).where(
                SecurityAlert.tenant_id == tenant_id,
                SecurityAlert.detected_at >= win_start,
                SecurityAlert.detected_at <= win_end,
            )
        )
    )
    total_alerts = len(alerts_in_window)
    active_alerts = sum(1 for a in alerts_in_window if a.status in ACTIVE_ALERT_STATUSES)
    critical_alerts = sum(
        1 for a in alerts_in_window if a.severity == "critical" and a.status in ACTIVE_ALERT_STATUSES
    )
    active_investigations = sum(
        1 for a in alerts_in_window if a.status in ("triaging", "investigating", "in_progress")
    )

    # Incidents
    incidents_in_window = list(
        db.scalars(
            select(SecurityIncident).where(
                SecurityIncident.tenant_id == tenant_id,
                SecurityIncident.created_at >= win_start,
                SecurityIncident.created_at <= win_end,
            )
        )
    )
    open_incidents = sum(1 for i in incidents_in_window if i.status in OPEN_INCIDENT_STATUSES)

    # Pending approvals (current tenant state)
    pending_approvals = int(
        db.scalar(
            select(func.count(ApprovalRequest.id)).where(
                ApprovalRequest.tenant_id == tenant_id,
                ApprovalRequest.status == "pending",
            )
        )
        or 0
    )

    # High-risk assets / entities
    high_risk_alerts = int(
        db.scalar(
            select(func.count(RiskScore.id)).where(
                RiskScore.tenant_id == tenant_id,
                RiskScore.risk_level.in_(("high", "critical")),
            )
        )
        or 0
    )
    high_risk_entities = int(
        db.scalar(
            select(func.count(SecurityEntity.id)).where(
                SecurityEntity.tenant_id == tenant_id,
                SecurityEntity.risk_score >= 70,
            )
        )
        or 0
    )

    # Active playbooks
    active_playbooks = int(
        db.scalar(
            select(func.count(SoarPlaybook.id)).where(
                SoarPlaybook.tenant_id == tenant_id,
                SoarPlaybook.is_enabled.is_(True),
            )
        )
        or 0
    )

    # Response actions in window
    response_actions = list(
        db.scalars(
            select(ResponseAction).where(
                ResponseAction.tenant_id == tenant_id,
                ResponseAction.created_at >= win_start,
                ResponseAction.created_at <= win_end,
            )
        )
    )
    response_outcomes: dict[str, int] = defaultdict(int)
    succeeded = 0
    terminal = 0
    for ra in response_actions:
        response_outcomes[ra.status] += 1
        if ra.status in ("executed", "succeeded", "completed"):
            succeeded += 1
            terminal += 1
        elif ra.status in ("failed", "error", "rejected", "cancelled"):
            terminal += 1
    response_success_rate = round((succeeded / terminal) * 100, 1) if terminal > 0 else None

    # Mean times
    mttd_minutes = _avg_diff_minutes([(a.first_seen_at, a.detected_at) for a in alerts_in_window])
    mttr_minutes = _avg_diff_minutes([(a.detected_at, a.acknowledged_at) for a in alerts_in_window])
    mttr_resolve_minutes = _avg_diff_minutes([(a.detected_at, a.resolved_at) for a in alerts_in_window])

    # Alert-to-incident conversion rate
    alert_ids_in_window = [a.id for a in alerts_in_window]
    converted_count = 0
    if alert_ids_in_window:
        converted_count = int(
            db.scalar(
                select(func.count(func.distinct(IncidentAlert.alert_id))).where(
                    IncidentAlert.tenant_id == tenant_id,
                    IncidentAlert.alert_id.in_(alert_ids_in_window),
                )
            )
            or 0
        )
    alert_to_incident_rate = (
        round((converted_count / total_alerts) * 100, 1) if total_alerts > 0 else None
    )

    # Security event activity over time (DB-side bucket fetch limited to window)
    event_ts_rows = list(
        db.execute(
            select(SecurityEvent.event_timestamp, SecurityEvent.severity).where(
                SecurityEvent.tenant_id == tenant_id,
                SecurityEvent.event_timestamp >= win_start,
                SecurityEvent.event_timestamp <= win_end,
            )
            .order_by(SecurityEvent.event_timestamp.asc())
            .limit(10000)
        )
    )
    event_buckets: dict[str, int] = defaultdict(int)
    for ts, _sev in event_ts_rows:
        event_buckets[_bucket_iso(ts, span)] += 1
    event_activity = [
        {"bucket": bucket, "count": count}
        for bucket, count in sorted(event_buckets.items())
    ]

    # Alert severity distribution
    alert_severity: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    threat_categories: dict[str, int] = defaultdict(int)
    rule_activity_map: dict[str, int] = defaultdict(int)
    for a in alerts_in_window:
        sev = a.severity if a.severity in alert_severity else "info"
        alert_severity[sev] += 1
        threat_categories[a.category or "uncategorized"] += 1
        rule_label = a.rule_name or a.rule_code or "Unknown rule"
        rule_activity_map[rule_label] += 1

    # Incident lifecycle distribution
    incident_lifecycle: dict[str, int] = defaultdict(int)
    for inc in incidents_in_window:
        incident_lifecycle[inc.status] += 1

    # Top correlated indicators
    ti_rows = list(
        db.execute(
            select(
                ThreatIndicator.value,
                ThreatIndicator.indicator_type,
                ThreatIndicator.severity,
                func.count(AlertIndicatorMatch.id).label("match_count"),
            )
            .join(AlertIndicatorMatch, AlertIndicatorMatch.indicator_id == ThreatIndicator.id)
            .where(
                AlertIndicatorMatch.tenant_id == tenant_id,
                AlertIndicatorMatch.created_at >= win_start,
                AlertIndicatorMatch.created_at <= win_end,
            )
            .group_by(
                ThreatIndicator.id,
                ThreatIndicator.value,
                ThreatIndicator.indicator_type,
                ThreatIndicator.severity,
            )
            .order_by(func.count(AlertIndicatorMatch.id).desc())
            .limit(10)
        )
    )
    top_indicators = [
        {
            "value": val,
            "indicator_type": itype,
            "severity": sev,
            "match_count": int(cnt),
        }
        for val, itype, sev, cnt in ti_rows
    ]

    # Risk score trends
    risk_rows = list(
        db.execute(
            select(RiskScore.calculated_at, RiskScore.score).where(
                RiskScore.tenant_id == tenant_id,
                RiskScore.calculated_at >= win_start,
                RiskScore.calculated_at <= win_end,
            )
            .order_by(RiskScore.calculated_at.asc())
            .limit(5000)
        )
    )
    risk_buckets: dict[str, list[int]] = defaultdict(list)
    for ts, score in risk_rows:
        risk_buckets[_bucket_iso(ts, span)].append(int(score))
    risk_trends = [
        {
            "bucket": bucket,
            "avg_score": round(sum(scores) / len(scores), 1),
            "max_score": max(scores),
            "count": len(scores),
        }
        for bucket, scores in sorted(risk_buckets.items())
    ]

    # Recent security activity feed
    recent_feed: list[dict[str, object]] = []
    for a in sorted(alerts_in_window, key=lambda x: _ensure_utc(x.detected_at), reverse=True)[:8]:
        recent_feed.append(
            {
                "id": a.id,
                "kind": "alert",
                "title": a.title,
                "code": a.alert_code,
                "severity": a.severity,
                "status": a.status,
                "timestamp": _ensure_utc(a.detected_at).isoformat(),
            }
        )
    for inc in sorted(incidents_in_window, key=lambda x: _ensure_utc(x.created_at), reverse=True)[:5]:
        recent_feed.append(
            {
                "id": inc.id,
                "kind": "incident",
                "title": inc.title,
                "code": inc.incident_code,
                "severity": inc.severity,
                "status": inc.status,
                "timestamp": _ensure_utc(inc.created_at).isoformat(),
            }
        )
    for ra in sorted(response_actions, key=lambda x: _ensure_utc(x.created_at), reverse=True)[:5]:
        recent_feed.append(
            {
                "id": ra.id,
                "kind": "response",
                "title": f"{ra.action_type} ({ra.target_id or ra.target_type})",
                "code": ra.action_code,
                "severity": "info",
                "status": ra.status,
                "timestamp": _ensure_utc(ra.created_at).isoformat(),
            }
        )
    recent_feed.sort(key=lambda item: str(item["timestamp"]), reverse=True)
    recent_feed = recent_feed[:15]

    ai_completed_count = int(
        db.scalar(
            select(func.count(AIAnalysis.id)).where(
                AIAnalysis.tenant_id == tenant_id,
                AIAnalysis.status == "completed",
                AIAnalysis.created_at >= win_start,
                AIAnalysis.created_at <= win_end,
            )
        )
        or 0
    )

    return {
        "time_range": resolved_range,
        "period_start": win_start.isoformat(),
        "period_end": win_end.isoformat(),
        "kpis": {
            "total_events": total_events,
            "active_alerts": active_alerts,
            "total_alerts": total_alerts,
            "critical_alerts": critical_alerts,
            "open_incidents": open_incidents,
            "active_investigations": active_investigations,
            "pending_approvals": pending_approvals,
            "high_risk_entities": max(high_risk_entities, high_risk_alerts),
            "active_playbooks": active_playbooks,
            "response_success_rate": response_success_rate,
            "mttd_minutes": mttd_minutes,
            "mttr_minutes": mttr_minutes,
            "mttr_resolve_minutes": mttr_resolve_minutes,
            "alert_to_incident_rate": alert_to_incident_rate,
            "ai_analyses_completed": ai_completed_count,
        },
        "charts": {
            "event_activity": event_activity,
            "alert_severity": [
                {"name": k, "value": v} for k, v in alert_severity.items()
            ],
            "incident_lifecycle": [
                {"name": k, "value": v} for k, v in sorted(incident_lifecycle.items())
            ],
            "threat_categories": [
                {"name": k, "value": v}
                for k, v in sorted(threat_categories.items(), key=lambda x: x[1], reverse=True)[:10]
            ],
            "top_indicators": top_indicators,
            "risk_trends": risk_trends,
            "rule_activity": [
                {"name": k, "value": v}
                for k, v in sorted(rule_activity_map.items(), key=lambda x: x[1], reverse=True)[:10]
            ],
            "response_outcomes": [
                {"name": k, "value": v} for k, v in sorted(response_outcomes.items())
            ],
        },
        "recent_activity": recent_feed,
        "kpi_methodology": KPI_METHODOLOGY,
        "has_data": (total_events + total_alerts + len(incidents_in_window)) > 0,
    }


def get_detection_analytics(
    db: Session,
    *,
    tenant_id: str,
    time_range: str = "30d",
    start: datetime | None = None,
    end: datetime | None = None,
) -> dict[str, object]:
    """Compute detection rule effectiveness and analytics strictly from DB records."""
    win_start, win_end, resolved_range = resolve_time_window(
        time_range=time_range, start=start, end=end
    )
    span = win_end - win_start

    rules = list(
        db.scalars(
            select(DetectionRule).where(DetectionRule.tenant_id == tenant_id)
        )
    )
    alerts = list(
        db.scalars(
            select(SecurityAlert).where(
                SecurityAlert.tenant_id == tenant_id,
                SecurityAlert.detected_at >= win_start,
                SecurityAlert.detected_at <= win_end,
            )
        )
    )
    runs = list(
        db.scalars(
            select(DetectionRun).where(
                DetectionRun.tenant_id == tenant_id,
                DetectionRun.started_at >= win_start,
                DetectionRun.started_at <= win_end,
            )
        )
    )

    alerts_by_rule: dict[str, list[SecurityAlert]] = defaultdict(list)
    trend_buckets: dict[str, int] = defaultdict(int)
    for a in alerts:
        key = a.rule_id or a.rule_code or "unlinked"
        alerts_by_rule[key].append(a)
        trend_buckets[_bucket_iso(a.detected_at, span)] += 1

    rule_metrics: list[dict[str, object]] = []
    for r in rules:
        matched = alerts_by_rule.get(r.id, [])
        if not matched and r.rule_code:
            matched = alerts_by_rule.get(r.rule_code, [])
        total_for_rule = len(matched)
        fp_count = sum(1 for a in matched if a.status == "false_positive")
        resolved_count = sum(1 for a in matched if a.status in RESOLVED_ALERT_STATUSES)
        sev_dist: dict[str, int] = defaultdict(int)
        for a in matched:
            sev_dist[a.severity] += 1
        avg_inv = _avg_diff_minutes([(a.detected_at, a.resolved_at) for a in matched])
        fp_rate = round((fp_count / total_for_rule) * 100, 1) if total_for_rule > 0 else None
        res_rate = round((resolved_count / total_for_rule) * 100, 1) if total_for_rule > 0 else None
        rule_metrics.append(
            {
                "rule_id": r.id,
                "rule_code": r.rule_code,
                "rule_name": r.name,
                "category": r.category,
                "severity": r.severity,
                "is_enabled": r.is_enabled,
                "mitre_technique": r.mitre_technique,
                "alerts_generated": total_for_rule,
                "false_positive_count": fp_count,
                "false_positive_rate": fp_rate,
                "resolved_count": resolved_count,
                "resolution_rate": res_rate,
                "avg_investigation_minutes": avg_inv,
                "severity_distribution": dict(sev_dist),
                "effectiveness_status": (
                    "insufficient_data"
                    if total_for_rule == 0
                    else "noisy"
                    if (fp_rate is not None and fp_rate >= 40.0)
                    else "effective"
                ),
            }
        )
    rule_metrics.sort(key=lambda x: int(x["alerts_generated"]), reverse=True)

    total_runs = len(runs)
    total_events_evaluated = sum(r.events_evaluated for r in runs)
    total_alerts_created = sum(r.alerts_created for r in runs)
    total_deduplicated = sum(r.alerts_deduplicated for r in runs)

    overall_fp = sum(1 for a in alerts if a.status == "false_positive")
    overall_resolved = sum(1 for a in alerts if a.status in RESOLVED_ALERT_STATUSES)
    overall_avg_inv = _avg_diff_minutes([(a.detected_at, a.resolved_at) for a in alerts])

    return {
        "time_range": resolved_range,
        "period_start": win_start.isoformat(),
        "period_end": win_end.isoformat(),
        "summary": {
            "total_rules": len(rules),
            "enabled_rules": sum(1 for r in rules if r.is_enabled),
            "total_alerts": len(alerts),
            "false_positive_rate": round((overall_fp / len(alerts)) * 100, 1) if alerts else None,
            "resolution_rate": round((overall_resolved / len(alerts)) * 100, 1) if alerts else None,
            "avg_investigation_minutes": overall_avg_inv,
            "detection_runs": total_runs,
            "events_evaluated": total_events_evaluated,
            "alerts_created_by_runs": total_alerts_created,
            "alerts_deduplicated": total_deduplicated,
        },
        "rule_metrics": rule_metrics,
        "detection_trends": [
            {"bucket": bucket, "count": count} for bucket, count in sorted(trend_buckets.items())
        ],
        "metric_notes": [
            "All rates are measured strictly from recorded database rows.",
            "False-positive rate requires alerts marked with status='false_positive'.",
            "Effectiveness status is 'insufficient_data' when no alerts were generated in the window.",
        ],
    }
