"""Phase 8 Unified Security Event & Investigation Timeline service.

Aggregates chronologically from real tenant-scoped database records:
- security_events
- detection_runs
- security_alerts (creation)
- alert_history (status & lifecycle changes)
- ai_analyses
- risk_score_history
- incident_history
- incident_notes
- approval_history
- response_execution_logs
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    AIAnalysis,
    AlertHistory,
    ApprovalHistory,
    ApprovalRequest,
    DetectionRun,
    IncidentAlert,
    IncidentHistory,
    IncidentNote,
    ResponseAction,
    ResponseExecutionLog,
    RiskScoreHistory,
    SecurityAlert,
    SecurityEvent,
    SecurityIncident,
)

SUPPORTED_TIMELINE_TYPES: frozenset[str] = frozenset(
    {
        "security_event",
        "detection_run",
        "alert_created",
        "alert_change",
        "ai_analysis",
        "risk_change",
        "incident_update",
        "analyst_note",
        "approval_decision",
        "soar_execution",
    }
)


def _utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def get_unified_timeline(
    db: Session,
    *,
    tenant_id: str,
    event_types: list[str] | None = None,
    severity: str | None = None,
    entity_value: str | None = None,
    incident_id: str | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    page: int = 1,
    page_size: int = 40,
) -> dict[str, object]:
    """Return a unified, chronologically ordered investigation timeline."""
    allowed_types = (
        {t for t in event_types if t in SUPPORTED_TIMELINE_TYPES}
        if event_types
        else set(SUPPORTED_TIMELINE_TYPES)
    )
    if not allowed_types:
        allowed_types = set(SUPPORTED_TIMELINE_TYPES)

    s_dt = _utc(start) if start else None
    e_dt = _utc(end) if end else None
    needle = entity_value.strip().lower() if entity_value and entity_value.strip() else None
    sev_filter = severity.strip().lower() if severity and severity.strip() != "all" else None

    # Scope to incident's linked alerts if incident_id is provided
    incident_alert_ids: set[str] | None = None
    if incident_id:
        inc = db.scalar(
            select(SecurityIncident).where(
                SecurityIncident.tenant_id == tenant_id,
                or_(SecurityIncident.id == incident_id, SecurityIncident.incident_code == incident_id),
            )
        )
        if not inc:
            return {"items": [], "total": 0, "page": max(1, page), "page_size": page_size}
        incident_id = inc.id
        incident_alert_ids = set(
            db.scalars(
                select(IncidentAlert.alert_id).where(
                    IncidentAlert.tenant_id == tenant_id,
                    IncidentAlert.incident_id == inc.id,
                )
            )
        )

    per_source_limit = 80
    items: list[dict[str, object]] = []

    def _matches_time(ts: datetime) -> bool:
        t = _utc(ts)
        if s_dt and t < s_dt:
            return False
        if e_dt and t > e_dt:
            return False
        return True

    def _matches_entity(values: list[str | None]) -> bool:
        if not needle:
            return True
        return any(v and needle in v.lower() for v in values)

    def _matches_severity(item_sev: str | None) -> bool:
        if not sev_filter:
            return True
        return (item_sev or "").lower() == sev_filter

    # 1. Security Events
    if "security_event" in allowed_types and not incident_id:
        q = select(SecurityEvent).where(SecurityEvent.tenant_id == tenant_id)
        if s_dt:
            q = q.where(SecurityEvent.event_timestamp >= s_dt)
        if e_dt:
            q = q.where(SecurityEvent.event_timestamp <= e_dt)
        if sev_filter:
            q = q.where(SecurityEvent.severity == sev_filter)
        for evt in db.scalars(q.order_by(SecurityEvent.event_timestamp.desc()).limit(per_source_limit)):
            if not _matches_entity([evt.source_ip, evt.destination_ip, evt.hostname, evt.username, evt.event_id]):
                continue
            items.append(
                {
                    "id": f"evt:{evt.id}",
                    "type": "security_event",
                    "timestamp": _utc(evt.event_timestamp).isoformat(),
                    "severity": evt.severity,
                    "title": f"{evt.event_category}: {evt.event_type}",
                    "summary": f"Source {evt.source} | Host {evt.hostname or '-'} | IP {evt.source_ip or '-'}",
                    "actor": evt.username,
                    "link": "/events",
                    "details": {
                        "event_id": evt.event_id,
                        "source": evt.source,
                        "source_ip": evt.source_ip,
                        "destination_ip": evt.destination_ip,
                        "hostname": evt.hostname,
                        "username": evt.username,
                    },
                }
            )

    # 2. Detection Runs
    if "detection_run" in allowed_types and not incident_id and not needle and not sev_filter:
        q = select(DetectionRun).where(DetectionRun.tenant_id == tenant_id)
        if s_dt:
            q = q.where(DetectionRun.started_at >= s_dt)
        if e_dt:
            q = q.where(DetectionRun.started_at <= e_dt)
        for run in db.scalars(q.order_by(DetectionRun.started_at.desc()).limit(30)):
            items.append(
                {
                    "id": f"run:{run.id}",
                    "type": "detection_run",
                    "timestamp": _utc(run.started_at).isoformat(),
                    "severity": "info",
                    "title": f"Detection run ({run.trigger_type})",
                    "summary": f"Evaluated {run.events_evaluated} events, created {run.alerts_created} alerts, deduplicated {run.alerts_deduplicated}",
                    "actor": None,
                    "link": "/rules",
                    "details": {
                        "status": run.status,
                        "rules_evaluated": run.rules_evaluated,
                        "events_evaluated": run.events_evaluated,
                        "alerts_created": run.alerts_created,
                        "alerts_deduplicated": run.alerts_deduplicated,
                    },
                }
            )

    # 3. Alert creation
    if "alert_created" in allowed_types:
        q = select(SecurityAlert).where(SecurityAlert.tenant_id == tenant_id)
        if incident_alert_ids is not None:
            if not incident_alert_ids:
                q = q.where(False)
            else:
                q = q.where(SecurityAlert.id.in_(incident_alert_ids))
        if s_dt:
            q = q.where(SecurityAlert.detected_at >= s_dt)
        if e_dt:
            q = q.where(SecurityAlert.detected_at <= e_dt)
        if sev_filter:
            q = q.where(SecurityAlert.severity == sev_filter)
        for al in db.scalars(q.order_by(SecurityAlert.detected_at.desc()).limit(per_source_limit)):
            if not _matches_entity([al.alert_code, al.source_ip, al.hostname, al.username, al.rule_code]):
                continue
            items.append(
                {
                    "id": f"al:{al.id}",
                    "type": "alert_created",
                    "timestamp": _utc(al.detected_at).isoformat(),
                    "severity": al.severity,
                    "title": f"Alert created: {al.alert_code}",
                    "summary": al.title,
                    "actor": al.assigned_to_email,
                    "link": f"/alerts/{al.alert_code}",
                    "details": {
                        "alert_code": al.alert_code,
                        "status": al.status,
                        "rule_name": al.rule_name,
                        "source_ip": al.source_ip,
                        "hostname": al.hostname,
                        "username": al.username,
                    },
                }
            )

    # 4. Alert history
    if "alert_change" in allowed_types and not sev_filter:
        q = select(AlertHistory).where(AlertHistory.tenant_id == tenant_id)
        if incident_alert_ids is not None:
            q = q.where(AlertHistory.alert_id.in_(incident_alert_ids) if incident_alert_ids else False)
        if s_dt:
            q = q.where(AlertHistory.created_at >= s_dt)
        if e_dt:
            q = q.where(AlertHistory.created_at <= e_dt)
        for h in db.scalars(q.order_by(AlertHistory.created_at.desc()).limit(per_source_limit)):
            if not _matches_entity([h.actor_email, h.detail, h.from_value, h.to_value]):
                continue
            items.append(
                {
                    "id": f"ah:{h.id}",
                    "type": "alert_change",
                    "timestamp": _utc(h.created_at).isoformat(),
                    "severity": "info",
                    "title": f"Alert {h.action}",
                    "summary": h.detail or f"{h.from_value or '-'} → {h.to_value or '-'}",
                    "actor": h.actor_email,
                    "link": f"/alerts/{h.alert_id}",
                    "details": {"action": h.action, "from": h.from_value, "to": h.to_value},
                }
            )

    # 5. AI Analyses
    if "ai_analysis" in allowed_types:
        q = select(AIAnalysis).where(AIAnalysis.tenant_id == tenant_id)
        if incident_alert_ids is not None:
            q = q.where(AIAnalysis.alert_id.in_(incident_alert_ids) if incident_alert_ids else False)
        if s_dt:
            q = q.where(AIAnalysis.created_at >= s_dt)
        if e_dt:
            q = q.where(AIAnalysis.created_at <= e_dt)
        for ai in db.scalars(q.order_by(AIAnalysis.created_at.desc()).limit(40)):
            if not _matches_severity(ai.risk_assessment or "info"):
                continue
            if not _matches_entity([ai.threat_summary, ai.threat_category, ai.requested_by_email]):
                continue
            items.append(
                {
                    "id": f"ai:{ai.id}",
                    "type": "ai_analysis",
                    "timestamp": _utc(ai.created_at).isoformat(),
                    "severity": ai.risk_assessment or "info",
                    "title": f"AI analysis ({ai.status})",
                    "summary": (ai.threat_summary or "Advisory analysis recorded")[:180],
                    "actor": ai.requested_by_email,
                    "link": "/assistant",
                    "details": {
                        "provider": ai.provider,
                        "model": ai.model,
                        "review_status": ai.review_status,
                        "confidence_score": ai.confidence_score,
                    },
                }
            )

    # 6. Risk score changes
    if "risk_change" in allowed_types:
        q = select(RiskScoreHistory).where(RiskScoreHistory.tenant_id == tenant_id)
        if incident_alert_ids is not None:
            q = q.where(RiskScoreHistory.alert_id.in_(incident_alert_ids) if incident_alert_ids else False)
        if s_dt:
            q = q.where(RiskScoreHistory.calculated_at >= s_dt)
        if e_dt:
            q = q.where(RiskScoreHistory.calculated_at <= e_dt)
        for rs in db.scalars(q.order_by(RiskScoreHistory.calculated_at.desc()).limit(40)):
            if not _matches_severity(rs.risk_level):
                continue
            if not _matches_entity([rs.reason, rs.alert_id]):
                continue
            items.append(
                {
                    "id": f"rk:{rs.id}",
                    "type": "risk_change",
                    "timestamp": _utc(rs.calculated_at).isoformat(),
                    "severity": rs.risk_level,
                    "title": f"Risk score: {rs.score}/100 ({rs.risk_level})",
                    "summary": rs.reason,
                    "actor": None,
                    "link": "/risk",
                    "details": {"score": rs.score, "risk_level": rs.risk_level, "reason": rs.reason},
                }
            )

    # 7. Incident updates
    if "incident_update" in allowed_types and not sev_filter:
        q = select(IncidentHistory).where(IncidentHistory.tenant_id == tenant_id)
        if incident_id:
            q = q.where(IncidentHistory.incident_id == incident_id)
        if s_dt:
            q = q.where(IncidentHistory.created_at >= s_dt)
        if e_dt:
            q = q.where(IncidentHistory.created_at <= e_dt)
        for ih in db.scalars(q.order_by(IncidentHistory.created_at.desc()).limit(per_source_limit)):
            if not _matches_entity([ih.actor_email, ih.detail, ih.incident_id]):
                continue
            items.append(
                {
                    "id": f"ih:{ih.id}",
                    "type": "incident_update",
                    "timestamp": _utc(ih.created_at).isoformat(),
                    "severity": "info",
                    "title": f"Incident {ih.action}",
                    "summary": ih.detail or f"{ih.from_value or '-'} → {ih.to_value or '-'}",
                    "actor": ih.actor_email,
                    "link": f"/incidents/{ih.incident_id}",
                    "details": {"action": ih.action, "from": ih.from_value, "to": ih.to_value},
                }
            )

    # 8. Analyst notes (incident notes)
    if "analyst_note" in allowed_types and not sev_filter:
        q = select(IncidentNote).where(IncidentNote.tenant_id == tenant_id)
        if incident_id:
            q = q.where(IncidentNote.incident_id == incident_id)
        if s_dt:
            q = q.where(IncidentNote.created_at >= s_dt)
        if e_dt:
            q = q.where(IncidentNote.created_at <= e_dt)
        for note in db.scalars(q.order_by(IncidentNote.created_at.desc()).limit(40)):
            if not _matches_entity([note.author_email, note.content, note.incident_id]):
                continue
            items.append(
                {
                    "id": f"in:{note.id}",
                    "type": "analyst_note",
                    "timestamp": _utc(note.created_at).isoformat(),
                    "severity": "info",
                    "title": f"Analyst note by {note.author_name}",
                    "summary": note.content[:180],
                    "actor": note.author_email,
                    "link": f"/incidents/{note.incident_id}",
                    "details": {"content": note.content},
                }
            )

    # 9. Approval decisions
    if "approval_decision" in allowed_types and not incident_id and not sev_filter:
        q = (
            select(ApprovalHistory, ApprovalRequest.approval_code)
            .join(ApprovalRequest, ApprovalRequest.id == ApprovalHistory.approval_request_id)
            .where(ApprovalHistory.tenant_id == tenant_id)
        )
        if s_dt:
            q = q.where(ApprovalHistory.created_at >= s_dt)
        if e_dt:
            q = q.where(ApprovalHistory.created_at <= e_dt)
        for ah, code in db.execute(q.order_by(ApprovalHistory.created_at.desc()).limit(40)):
            if not _matches_entity([ah.actor_email, ah.comment, code]):
                continue
            items.append(
                {
                    "id": f"ap:{ah.id}",
                    "type": "approval_decision",
                    "timestamp": _utc(ah.created_at).isoformat(),
                    "severity": "info",
                    "title": f"Approval {code}: {ah.action}",
                    "summary": ah.comment or f"{ah.from_status or '-'} → {ah.to_status or '-'}",
                    "actor": ah.actor_email,
                    "link": "/approvals",
                    "details": {"approval_code": code, "from_status": ah.from_status, "to_status": ah.to_status},
                }
            )

    # 10. SOAR execution logs
    if "soar_execution" in allowed_types and not incident_id and not sev_filter:
        q = (
            select(ResponseExecutionLog, ResponseAction.action_code)
            .join(ResponseAction, ResponseAction.id == ResponseExecutionLog.response_action_id)
            .where(ResponseExecutionLog.tenant_id == tenant_id)
        )
        if s_dt:
            q = q.where(ResponseExecutionLog.created_at >= s_dt)
        if e_dt:
            q = q.where(ResponseExecutionLog.created_at <= e_dt)
        for log_row, code in db.execute(q.order_by(ResponseExecutionLog.created_at.desc()).limit(40)):
            if not _matches_entity([log_row.message, code]):
                continue
            items.append(
                {
                    "id": f"soar:{log_row.id}",
                    "type": "soar_execution",
                    "timestamp": _utc(log_row.created_at).isoformat(),
                    "severity": "high" if log_row.level == "error" else "info",
                    "title": f"SOAR {code} ({log_row.level})",
                    "summary": log_row.message,
                    "actor": None,
                    "link": "/response",
                    "details": {"action_code": code, "level": log_row.level, "detail": log_row.detail},
                }
            )

    items = [item for item in items if _matches_time(datetime.fromisoformat(str(item["timestamp"])))]
    items.sort(key=lambda x: str(x["timestamp"]), reverse=True)

    safe_page = max(1, page)
    safe_size = min(max(1, page_size), 100)
    total = len(items)
    start_idx = (safe_page - 1) * safe_size
    page_items = items[start_idx : start_idx + safe_size]

    return {
        "items": page_items,
        "total": total,
        "page": safe_page,
        "page_size": safe_size,
        "available_types": sorted(SUPPORTED_TIMELINE_TYPES),
    }
