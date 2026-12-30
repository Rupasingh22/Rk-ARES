"""Phase 8 SOC Reporting Center service.

Generates all 8 report types strictly from real database records, persists
report metadata & JSON payload in ``generated_reports``, and exports CSV with
formula-injection neutralization.
"""

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
import io
import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import (
    ApprovalRequest,
    GeneratedReport,
    ResponseAction,
    RiskScore,
    SecurityAlert,
    SecurityEvent,
    SecurityIncident,
    ThreatIndicator,
)
from app.services.hunting import sanitize_csv_cell
from app.services.soc_analytics import get_detection_analytics, get_soc_summary

REPORT_TYPES: dict[str, dict[str, object]] = {
    "daily_soc_summary": {"label": "Daily SOC Summary", "default_days": 1},
    "weekly_security_report": {"label": "Weekly Security Report", "default_days": 7},
    "monthly_security_report": {"label": "Monthly Security Report", "default_days": 30},
    "incident_investigation_report": {"label": "Incident Investigation Report", "default_days": 30},
    "detection_effectiveness_report": {"label": "Detection Effectiveness Report", "default_days": 30},
    "threat_intelligence_report": {"label": "Threat Intelligence Report", "default_days": 30},
    "soar_response_report": {"label": "SOAR Response Report", "default_days": 30},
    "risk_assessment_report": {"label": "Risk Assessment Report", "default_days": 30},
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _utc(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _new_report_code() -> str:
    return f"RPT-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"


def generate_report(
    db: Session,
    *,
    tenant_id: str,
    report_type: str,
    title: str | None = None,
    period_start: datetime | None = None,
    period_end: datetime | None = None,
    actor_user_id: str,
    actor_email: str,
) -> GeneratedReport:
    if report_type not in REPORT_TYPES:
        raise ValueError(f"Unsupported report_type '{report_type}'.")

    meta = REPORT_TYPES[report_type]
    now = _utcnow()
    end_dt = _utc(period_end) if period_end else now
    start_dt = _utc(period_start) if period_start else (end_dt - timedelta(days=int(meta["default_days"])))
    if end_dt < start_dt:
        start_dt, end_dt = end_dt, start_dt

    report_title = (title or f"{meta['label']} ({start_dt.strftime('%Y-%m-%d')} to {end_dt.strftime('%Y-%m-%d')})").strip()[:200]
    payload: dict[str, object] = {}
    record_count = 0

    if report_type in ("daily_soc_summary", "weekly_security_report", "monthly_security_report"):
        summary = get_soc_summary(db, tenant_id=tenant_id, time_range="custom", start=start_dt, end=end_dt)
        kpis = summary["kpis"]
        payload = {"kpis": kpis, "charts": summary["charts"], "kpi_methodology": summary["kpi_methodology"]}
        if isinstance(kpis, dict):
            record_count = int(kpis.get("total_events", 0)) + int(kpis.get("total_alerts", 0))

    elif report_type == "incident_investigation_report":
        incidents = list(
            db.scalars(
                select(SecurityIncident)
                .where(
                    SecurityIncident.tenant_id == tenant_id,
                    SecurityIncident.created_at >= start_dt,
                    SecurityIncident.created_at <= end_dt,
                )
                .order_by(SecurityIncident.created_at.desc())
                .limit(200)
            )
        )
        rows = [
            {
                "incident_code": i.incident_code,
                "title": i.title,
                "severity": i.severity,
                "priority": i.priority,
                "status": i.status,
                "category": i.category,
                "assigned_to_email": i.assigned_to_email,
                "created_at": _utc(i.created_at).isoformat(),
            }
            for i in incidents
        ]
        payload = {"incidents": rows, "total_incidents": len(rows)}
        record_count = len(rows)

    elif report_type == "detection_effectiveness_report":
        da = get_detection_analytics(db, tenant_id=tenant_id, time_range="custom", start=start_dt, end=end_dt)
        payload = {"summary": da["summary"], "rule_metrics": da["rule_metrics"], "metric_notes": da["metric_notes"]}
        summary_d = da["summary"]
        if isinstance(summary_d, dict):
            record_count = int(summary_d.get("total_rules", 0))

    elif report_type == "threat_intelligence_report":
        indicators = list(
            db.scalars(
                select(ThreatIndicator)
                .where(ThreatIndicator.tenant_id == tenant_id)
                .order_by(ThreatIndicator.last_seen_at.desc())
                .limit(200)
            )
        )
        rows = [
            {
                "indicator_type": ind.indicator_type,
                "value": ind.value,
                "threat_category": ind.threat_category,
                "severity": ind.severity,
                "confidence": ind.confidence,
                "source": ind.source,
                "is_active": ind.is_active,
            }
            for ind in indicators
        ]
        payload = {
            "indicators": rows,
            "total_indicators": len(rows),
            "active_indicators": sum(1 for r in rows if r["is_active"]),
        }
        record_count = len(rows)

    elif report_type == "soar_response_report":
        actions = list(
            db.scalars(
                select(ResponseAction)
                .where(
                    ResponseAction.tenant_id == tenant_id,
                    ResponseAction.created_at >= start_dt,
                    ResponseAction.created_at <= end_dt,
                )
                .order_by(ResponseAction.created_at.desc())
                .limit(200)
            )
        )
        approvals = int(
            db.scalar(
                select(func.count(ApprovalRequest.id)).where(
                    ApprovalRequest.tenant_id == tenant_id,
                    ApprovalRequest.created_at >= start_dt,
                    ApprovalRequest.created_at <= end_dt,
                )
            )
            or 0
        )
        rows = [
            {
                "action_code": a.action_code,
                "action_type": a.action_type,
                "target_id": a.target_id,
                "status": a.status,
                "dry_run": a.dry_run,
                "provider": a.provider,
                "created_at": _utc(a.created_at).isoformat(),
            }
            for a in actions
        ]
        payload = {"response_actions": rows, "total_actions": len(rows), "approvals_in_period": approvals}
        record_count = len(rows)

    elif report_type == "risk_assessment_report":
        scores = list(
            db.execute(
                select(RiskScore, SecurityAlert.alert_code, SecurityAlert.title)
                .join(SecurityAlert, SecurityAlert.id == RiskScore.alert_id)
                .where(RiskScore.tenant_id == tenant_id)
                .order_by(RiskScore.score.desc())
                .limit(200)
            )
        )
        rows = [
            {
                "alert_code": code,
                "title": atitle,
                "score": rs.score,
                "risk_level": rs.risk_level,
                "ti_match_count": rs.ti_match_count,
                "calculated_at": _utc(rs.calculated_at).isoformat(),
            }
            for rs, code, atitle in scores
        ]
        avg_score = round(sum(int(r["score"]) for r in rows) / len(rows), 1) if rows else None
        payload = {"risk_scores": rows, "total_scored_alerts": len(rows), "average_score": avg_score}
        record_count = len(rows)

    report = GeneratedReport(
        report_code=_new_report_code(),
        tenant_id=tenant_id,
        report_type=report_type,
        title=report_title,
        period_start=start_dt,
        period_end=end_dt,
        payload=payload,
        record_count=record_count,
        generated_by_user_id=actor_user_id,
        generated_by_email=actor_email,
        created_at=now,
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report


def list_reports(db: Session, *, tenant_id: str, limit: int = 50) -> list[GeneratedReport]:
    return list(
        db.scalars(
            select(GeneratedReport)
            .where(GeneratedReport.tenant_id == tenant_id)
            .order_by(GeneratedReport.created_at.desc())
            .limit(min(max(1, limit), 200))
        )
    )


def get_report(db: Session, *, tenant_id: str, report_id: str) -> GeneratedReport | None:
    return db.scalar(
        select(GeneratedReport).where(
            GeneratedReport.tenant_id == tenant_id,
            GeneratedReport.id == report_id,
        )
    )


def export_report_csv(report: GeneratedReport) -> str:
    """Export a generated report as formula-safe CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["report_code", "report_type", "title", "period_start", "period_end", "generated_by"])
    writer.writerow(
        [
            sanitize_csv_cell(report.report_code),
            sanitize_csv_cell(report.report_type),
            sanitize_csv_cell(report.title),
            sanitize_csv_cell(_utc(report.period_start).isoformat()),
            sanitize_csv_cell(_utc(report.period_end).isoformat()),
            sanitize_csv_cell(report.generated_by_email or ""),
        ]
    )
    writer.writerow([])

    payload = report.payload or {}
    # Write tabular section if present
    list_key = None
    for candidate in ("incidents", "rule_metrics", "indicators", "response_actions", "risk_scores"):
        if isinstance(payload.get(candidate), list):
            list_key = candidate
            break

    if list_key:
        rows = payload[list_key]
        if isinstance(rows, list) and rows and isinstance(rows[0], dict):
            cols = [k for k in rows[0].keys() if not isinstance(rows[0][k], (dict, list))]
            writer.writerow(cols)
            for row in rows:
                writer.writerow([sanitize_csv_cell(row.get(c, "")) for c in cols])
    elif isinstance(payload.get("kpis"), dict):
        writer.writerow(["metric", "value"])
        for k, v in payload["kpis"].items():
            writer.writerow([sanitize_csv_cell(k), sanitize_csv_cell(v)])

    return buf.getvalue()
