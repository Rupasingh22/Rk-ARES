"""Phase 8 Unified SOC Analyst Workspace service."""

from __future__ import annotations

from datetime import timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    AlertNote,
    ApprovalRequest,
    IncidentNote,
    SavedHuntingQuery,
    SecurityAlert,
    SecurityIncident,
)
from app.services.soc_analytics import ACTIVE_ALERT_STATUSES, OPEN_INCIDENT_STATUSES


def _iso(dt: object) -> str | None:
    if dt is None:
        return None
    if hasattr(dt, "tzinfo"):
        return (dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).isoformat()  # type: ignore[union-attr]
    return str(dt)


def get_analyst_workspace(
    db: Session,
    *,
    tenant_id: str,
    user_id: str,
    user_email: str,
    permissions: frozenset[str],
) -> dict[str, object]:
    """Return personalized, permission-aware analyst workspace data."""
    my_alerts: list[dict[str, object]] = []
    if "alerts:read" in permissions:
        rows = list(
            db.scalars(
                select(SecurityAlert)
                .where(
                    SecurityAlert.tenant_id == tenant_id,
                    SecurityAlert.assigned_to_user_id == user_id,
                )
                .order_by(SecurityAlert.detected_at.desc())
                .limit(20)
            )
        )
        my_alerts = [
            {
                "id": a.id,
                "alert_code": a.alert_code,
                "title": a.title,
                "severity": a.severity,
                "status": a.status,
                "detected_at": _iso(a.detected_at),
            }
            for a in rows
        ]

    my_incidents: list[dict[str, object]] = []
    if "incidents:read" in permissions:
        rows = list(
            db.scalars(
                select(SecurityIncident)
                .where(
                    SecurityIncident.tenant_id == tenant_id,
                    SecurityIncident.assigned_to_user_id == user_id,
                )
                .order_by(SecurityIncident.updated_at.desc())
                .limit(20)
            )
        )
        my_incidents = [
            {
                "id": i.id,
                "incident_code": i.incident_code,
                "title": i.title,
                "severity": i.severity,
                "priority": i.priority,
                "status": i.status,
                "updated_at": _iso(i.updated_at),
            }
            for i in rows
        ]

    pending_approvals: list[dict[str, object]] = []
    if "approvals:read" in permissions:
        rows = list(
            db.scalars(
                select(ApprovalRequest)
                .where(
                    ApprovalRequest.tenant_id == tenant_id,
                    ApprovalRequest.status == "pending",
                )
                .order_by(ApprovalRequest.created_at.desc())
                .limit(15)
            )
        )
        pending_approvals = [
            {
                "id": a.id,
                "approval_code": a.approval_code,
                "action_type": a.action_type,
                "target_id": a.target_id,
                "risk_level": a.risk_level,
                "requested_by_email": a.requested_by_email,
                "created_at": _iso(a.created_at),
            }
            for a in rows
        ]

    saved_queries: list[dict[str, object]] = []
    if "hunting:read" in permissions:
        rows = list(
            db.scalars(
                select(SavedHuntingQuery)
                .where(SavedHuntingQuery.tenant_id == tenant_id)
                .order_by(SavedHuntingQuery.updated_at.desc())
                .limit(10)
            )
        )
        saved_queries = [
            {
                "id": q.id,
                "name": q.name,
                "target_type": q.target_type,
                "filter_count": len(q.filters or []),
                "updated_at": _iso(q.updated_at),
            }
            for q in rows
        ]

    recent_investigations: list[dict[str, object]] = []
    if "alerts:read" in permissions:
        inv_rows = list(
            db.scalars(
                select(SecurityAlert)
                .where(
                    SecurityAlert.tenant_id == tenant_id,
                    SecurityAlert.status.in_(("triaging", "investigating", "in_progress", "escalated")),
                )
                .order_by(SecurityAlert.updated_at.desc())
                .limit(10)
            )
        )
        recent_investigations = [
            {
                "id": a.id,
                "code": a.alert_code,
                "title": a.title,
                "severity": a.severity,
                "status": a.status,
                "link": f"/alerts/{a.alert_code}",
                "updated_at": _iso(a.updated_at),
            }
            for a in inv_rows
        ]

    # Analyst notes (own recent notes across alerts and incidents)
    analyst_notes: list[dict[str, object]] = []
    if "alerts:read" in permissions:
        for n in db.scalars(
            select(AlertNote)
            .where(AlertNote.tenant_id == tenant_id, AlertNote.author_user_id == user_id)
            .order_by(AlertNote.created_at.desc())
            .limit(8)
        ):
            analyst_notes.append(
                {
                    "id": f"an:{n.id}",
                    "kind": "alert",
                    "content": n.content,
                    "link": f"/alerts/{n.alert_id}",
                    "created_at": _iso(n.created_at),
                }
            )
    if "incidents:read" in permissions:
        for n in db.scalars(
            select(IncidentNote)
            .where(IncidentNote.tenant_id == tenant_id, IncidentNote.author_user_id == user_id)
            .order_by(IncidentNote.created_at.desc())
            .limit(8)
        ):
            analyst_notes.append(
                {
                    "id": f"in:{n.id}",
                    "kind": "incident",
                    "content": n.content,
                    "link": f"/incidents/{n.incident_id}",
                    "created_at": _iso(n.created_at),
                }
            )
    analyst_notes.sort(key=lambda x: str(x["created_at"] or ""), reverse=True)
    analyst_notes = analyst_notes[:10]

    # High-priority tasks derived from real assigned/pending items
    high_priority_tasks: list[dict[str, object]] = []
    for a in my_alerts:
        if a["severity"] in ("critical", "high") and a["status"] in ACTIVE_ALERT_STATUSES:
            high_priority_tasks.append(
                {
                    "id": f"task-al:{a['id']}",
                    "kind": "alert",
                    "severity": a["severity"],
                    "title": f"Triage {a['alert_code']}: {a['title']}",
                    "link": f"/alerts/{a['alert_code']}",
                }
            )
    for i in my_incidents:
        if i["severity"] in ("critical", "high") and i["status"] in OPEN_INCIDENT_STATUSES:
            high_priority_tasks.append(
                {
                    "id": f"task-inc:{i['id']}",
                    "kind": "incident",
                    "severity": i["severity"],
                    "title": f"Investigate {i['incident_code']}: {i['title']}",
                    "link": f"/incidents/{i['incident_code']}",
                }
            )
    for ap in pending_approvals[:5]:
        high_priority_tasks.append(
            {
                "id": f"task-ap:{ap['id']}",
                "kind": "approval",
                "severity": ap["risk_level"],
                "title": f"Review approval {ap['approval_code']} ({ap['action_type']})",
                "link": "/approvals",
            }
        )

    return {
        "user": {"id": user_id, "email": user_email},
        "counts": {
            "my_alerts": len(my_alerts),
            "my_incidents": len(my_incidents),
            "pending_approvals": len(pending_approvals),
            "saved_queries": len(saved_queries),
            "high_priority_tasks": len(high_priority_tasks),
        },
        "my_alerts": my_alerts,
        "my_incidents": my_incidents,
        "pending_approvals": pending_approvals,
        "recent_investigations": recent_investigations,
        "saved_queries": saved_queries,
        "high_priority_tasks": high_priority_tasks,
        "analyst_notes": analyst_notes,
    }
