"""Phase 5 tenant-scoped alert management, lifecycle transitions, notes, and dashboard service."""

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.db.models import (
    AlertEvent,
    AlertHistory,
    AlertNote,
    SecurityAlert,
    User,
)

VALID_ALERT_STATUSES = ("new", "acknowledged", "investigating", "resolved", "false_positive")
OPEN_ALERT_STATUSES = ("new", "acknowledged", "investigating")

ALLOWED_STATUS_TRANSITIONS: dict[str, frozenset[str]] = {
    "new": frozenset({"acknowledged", "investigating", "resolved", "false_positive"}),
    "acknowledged": frozenset({"new", "investigating", "resolved", "false_positive"}),
    "investigating": frozenset({"acknowledged", "resolved", "false_positive"}),
    "resolved": frozenset({"investigating"}),
    "false_positive": frozenset({"investigating"}),
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def list_alerts(
    db: Session,
    *,
    tenant_id: str,
    page: int = 1,
    page_size: int = 20,
    severity: str | None = None,
    status: str | None = None,
    assigned_to: str | None = None,
    rule_id: str | None = None,
    search: str | None = None,
    since_hours: int | None = None,
    sort_by: str = "detected_at",
    sort_dir: str = "desc",
) -> tuple[list[SecurityAlert], int]:
    filters: list[Any] = [SecurityAlert.tenant_id == tenant_id]
    if severity and severity != "all":
        filters.append(SecurityAlert.severity == severity.strip().lower())
    if status and status != "all":
        filters.append(SecurityAlert.status == status.strip().lower())
    if assigned_to and assigned_to != "all":
        if assigned_to == "unassigned":
            filters.append(SecurityAlert.assigned_to_user_id.is_(None))
        else:
            filters.append(SecurityAlert.assigned_to_user_id == assigned_to)
    if rule_id and rule_id.strip():
        filters.append(SecurityAlert.rule_id == rule_id.strip())
    if since_hours and since_hours > 0:
        cutoff = _utcnow() - timedelta(hours=since_hours)
        filters.append(SecurityAlert.detected_at >= cutoff)
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        filters.append(
            SecurityAlert.alert_code.ilike(pattern)
            | SecurityAlert.title.ilike(pattern)
            | SecurityAlert.rule_name.ilike(pattern)
            | SecurityAlert.source_ip.ilike(pattern)
            | SecurityAlert.username.ilike(pattern)
            | SecurityAlert.hostname.ilike(pattern)
        )

    total = db.scalar(select(func.count(SecurityAlert.id)).where(*filters)) or 0

    sort_col_map = {
        "detected_at": SecurityAlert.detected_at,
        "last_seen_at": SecurityAlert.last_seen_at,
        "severity": SecurityAlert.severity,
        "status": SecurityAlert.status,
        "event_count": SecurityAlert.event_count,
    }
    sort_col = sort_col_map.get(sort_by, SecurityAlert.detected_at)
    order_expr = sort_col.asc() if sort_dir.lower() == "asc" else sort_col.desc()

    rows = list(
        db.scalars(
            select(SecurityAlert)
            .where(*filters)
            .order_by(order_expr)
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return rows, total


def get_alert_detail(
    db: Session,
    *,
    tenant_id: str,
    alert_ref: str,
) -> SecurityAlert | None:
    return db.scalar(
        select(SecurityAlert)
        .options(
            joinedload(SecurityAlert.alert_events).joinedload(AlertEvent.security_event),
            joinedload(SecurityAlert.notes),
            joinedload(SecurityAlert.history),
        )
        .where(
            SecurityAlert.tenant_id == tenant_id,
            (SecurityAlert.id == alert_ref) | (SecurityAlert.alert_code == alert_ref),
        )
    )


def update_alert_status(
    db: Session,
    *,
    alert: SecurityAlert,
    new_status: str,
    actor_user_id: str,
    actor_email: str,
    reason: str = "",
) -> tuple[bool, str | None]:
    target = new_status.strip().lower()
    if target not in VALID_ALERT_STATUSES:
        return False, f"Invalid alert status '{new_status}'"
    if target == alert.status:
        return True, None
    allowed = ALLOWED_STATUS_TRANSITIONS.get(alert.status, frozenset())
    if target not in allowed:
        return False, f"Cannot transition alert from '{alert.status}' to '{target}'"

    prev_status = alert.status
    now = _utcnow()
    alert.status = target
    if target == "acknowledged" and alert.acknowledged_at is None:
        alert.acknowledged_at = now
    if target in ("resolved", "false_positive"):
        alert.resolved_at = now
    elif target == "investigating":
        alert.resolved_at = None
    alert.updated_at = now

    detail_msg = f"Status changed from {prev_status} to {target}"
    if reason.strip():
        detail_msg = f"{detail_msg}: {reason.strip()}"[:255]

    db.add(alert)
    db.add(
        AlertHistory(
            tenant_id=alert.tenant_id,
            alert_id=alert.id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action="status_changed",
            from_value=prev_status,
            to_value=target,
            detail=detail_msg,
        )
    )
    db.commit()
    db.refresh(alert)
    return True, None


def assign_alert(
    db: Session,
    *,
    alert: SecurityAlert,
    assignee_user_id: str | None,
    actor_user_id: str,
    actor_email: str,
) -> tuple[bool, str | None]:
    prev_email = alert.assigned_to_email
    if assignee_user_id is None:
        alert.assigned_to_user_id = None
        alert.assigned_to_email = None
        alert.updated_at = _utcnow()
        db.add(alert)
        db.add(
            AlertHistory(
                tenant_id=alert.tenant_id,
                alert_id=alert.id,
                actor_user_id=actor_user_id,
                actor_email=actor_email,
                action="unassigned",
                from_value=prev_email,
                to_value=None,
                detail="Alert unassigned",
            )
        )
        db.commit()
        db.refresh(alert)
        return True, None

    assignee = db.scalar(
        select(User).where(
            User.id == assignee_user_id,
            User.tenant_id == alert.tenant_id,
            User.is_active.is_(True),
        )
    )
    if assignee is None:
        return False, "Assignee not found in your organization"

    alert.assigned_to_user_id = assignee.id
    alert.assigned_to_email = assignee.email
    alert.updated_at = _utcnow()
    db.add(alert)
    db.add(
        AlertHistory(
            tenant_id=alert.tenant_id,
            alert_id=alert.id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action="assigned",
            from_value=prev_email,
            to_value=assignee.email,
            detail=f"Alert assigned to {assignee.email}",
        )
    )
    db.commit()
    db.refresh(alert)
    return True, None


def add_alert_note(
    db: Session,
    *,
    alert: SecurityAlert,
    author_user_id: str,
    author_email: str,
    author_name: str,
    content: str,
) -> AlertNote:
    note = AlertNote(
        tenant_id=alert.tenant_id,
        alert_id=alert.id,
        author_user_id=author_user_id,
        author_email=author_email,
        author_name=author_name,
        content=content.strip(),
    )
    db.add(note)
    db.add(
        AlertHistory(
            tenant_id=alert.tenant_id,
            alert_id=alert.id,
            actor_user_id=author_user_id,
            actor_email=author_email,
            action="note_added",
            detail=f"Investigation note added by {author_email}",
        )
    )
    alert.updated_at = _utcnow()
    db.add(alert)
    db.commit()
    db.refresh(note)
    return note


def list_assignable_users(db: Session, *, tenant_id: str) -> list[User]:
    return list(
        db.scalars(
            select(User)
            .where(User.tenant_id == tenant_id, User.is_active.is_(True))
            .order_by(User.email.asc())
        )
    )


def get_alert_dashboard_summary(
    db: Session,
    *,
    tenant_id: str,
    days: int = 7,
) -> dict[str, Any]:
    total = db.scalar(
        select(func.count(SecurityAlert.id)).where(SecurityAlert.tenant_id == tenant_id)
    ) or 0
    open_count = db.scalar(
        select(func.count(SecurityAlert.id)).where(
            SecurityAlert.tenant_id == tenant_id,
            SecurityAlert.status.in_(OPEN_ALERT_STATUSES),
        )
    ) or 0
    critical_count = db.scalar(
        select(func.count(SecurityAlert.id)).where(
            SecurityAlert.tenant_id == tenant_id,
            SecurityAlert.severity == "critical",
        )
    ) or 0
    high_count = db.scalar(
        select(func.count(SecurityAlert.id)).where(
            SecurityAlert.tenant_id == tenant_id,
            SecurityAlert.severity == "high",
        )
    ) or 0
    resolved_count = db.scalar(
        select(func.count(SecurityAlert.id)).where(
            SecurityAlert.tenant_id == tenant_id,
            SecurityAlert.status.in_(("resolved", "false_positive")),
        )
    ) or 0

    sev_rows = db.execute(
        select(SecurityAlert.severity, func.count(SecurityAlert.id))
        .where(SecurityAlert.tenant_id == tenant_id)
        .group_by(SecurityAlert.severity)
    ).all()
    by_severity = {str(r[0]): int(r[1]) for r in sev_rows}

    status_rows = db.execute(
        select(SecurityAlert.status, func.count(SecurityAlert.id))
        .where(SecurityAlert.tenant_id == tenant_id)
        .group_by(SecurityAlert.status)
    ).all()
    by_status = {str(r[0]): int(r[1]) for r in status_rows}

    top_rule_rows = db.execute(
        select(
            SecurityAlert.rule_code,
            SecurityAlert.rule_name,
            SecurityAlert.severity,
            func.count(SecurityAlert.id).label("cnt"),
        )
        .where(SecurityAlert.tenant_id == tenant_id)
        .group_by(SecurityAlert.rule_code, SecurityAlert.rule_name, SecurityAlert.severity)
        .order_by(func.count(SecurityAlert.id).desc())
        .limit(6)
    ).all()
    top_rules = [
        {
            "rule_code": row[0] or "CUSTOM",
            "rule_name": row[1],
            "severity": row[2],
            "alert_count": int(row[3]),
        }
        for row in top_rule_rows
    ]

    recent_alerts = list(
        db.scalars(
            select(SecurityAlert)
            .where(SecurityAlert.tenant_id == tenant_id)
            .order_by(SecurityAlert.detected_at.desc())
            .limit(8)
        )
    )

    now = _utcnow()
    window_days = max(1, min(30, days))
    cutoff = (now - timedelta(days=window_days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    trend_alerts = list(
        db.scalars(
            select(SecurityAlert).where(
                SecurityAlert.tenant_id == tenant_id,
                SecurityAlert.detected_at >= cutoff,
            )
        )
    )
    buckets: dict[str, dict[str, Any]] = {}
    for offset in range(window_days):
        day = (cutoff + timedelta(days=offset)).strftime("%Y-%m-%d")
        buckets[day] = {
            "bucket": day,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "informational": 0,
            "total": 0,
        }
    for alert in trend_alerts:
        dt = alert.detected_at
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        key = dt.astimezone(timezone.utc).strftime("%Y-%m-%d")
        if key in buckets:
            sev = (
                alert.severity
                if alert.severity in ("critical", "high", "medium", "low", "informational")
                else "informational"
            )
            buckets[key][sev] += 1
            buckets[key]["total"] += 1

    return {
        "total_alerts": total,
        "open_alerts": open_count,
        "critical_alerts": critical_count,
        "high_alerts": high_count,
        "resolved_alerts": resolved_count,
        "by_severity": by_severity,
        "by_status": by_status,
        "top_rules": top_rules,
        "trends": list(buckets.values()),
        "recent_alerts": recent_alerts,
    }
