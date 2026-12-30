"""Phase 7 Security Incident Management service."""

from datetime import datetime, timezone
import secrets
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.db.models import (
    AlertEvent,
    IncidentAlert,
    IncidentHistory,
    IncidentNote,
    SecurityAlert,
    SecurityIncident,
    User,
)

VALID_INCIDENT_STATUSES = (
    "new",
    "triage",
    "investigating",
    "containment",
    "eradication",
    "recovery",
    "resolved",
    "closed",
)
VALID_SEVERITIES = ("critical", "high", "medium", "low", "informational")
VALID_PRIORITIES = ("p1", "p2", "p3", "p4")

ALLOWED_INCIDENT_TRANSITIONS: dict[str, frozenset[str]] = {
    "new": frozenset({"triage", "investigating", "containment", "resolved", "closed"}),
    "triage": frozenset({"investigating", "containment", "resolved", "closed"}),
    "investigating": frozenset({"triage", "containment", "eradication", "recovery", "resolved", "closed"}),
    "containment": frozenset({"investigating", "eradication", "recovery", "resolved", "closed"}),
    "eradication": frozenset({"containment", "recovery", "resolved", "closed"}),
    "recovery": frozenset({"eradication", "resolved", "closed"}),
    "resolved": frozenset({"investigating", "recovery", "closed"}),
    "closed": frozenset({"investigating"}),
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _new_incident_code() -> str:
    return f"INC-{secrets.token_hex(4).upper()}"


def create_incident(
    db: Session,
    *,
    tenant_id: str,
    title: str,
    description: str = "",
    severity: str = "medium",
    priority: str = "p3",
    category: str = "general",
    alert_refs: list[str] | None = None,
    evidence_refs: list[dict[str, object]] | None = None,
    actor_user_id: str | None = None,
    actor_email: str | None = None,
) -> SecurityIncident:
    sev = severity.strip().lower()
    if sev not in VALID_SEVERITIES:
        raise ValueError(f"severity must be one of: {', '.join(VALID_SEVERITIES)}")
    prio = priority.strip().lower()
    if prio not in VALID_PRIORITIES:
        raise ValueError(f"priority must be one of: {', '.join(VALID_PRIORITIES)}")

    incident = SecurityIncident(
        incident_code=_new_incident_code(),
        tenant_id=tenant_id,
        title=title.strip()[:200],
        description=description.strip(),
        severity=sev,
        priority=prio,
        category=category.strip().lower()[:64] or "general",
        status="new",
        evidence_refs=evidence_refs or [],
        created_by_user_id=actor_user_id,
    )
    db.add(incident)
    db.flush()

    db.add(
        IncidentHistory(
            tenant_id=tenant_id,
            incident_id=incident.id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action="created",
            to_value="new",
            detail=f"Incident {incident.incident_code} created ({sev}/{prio})",
        )
    )

    if alert_refs:
        for ref in alert_refs:
            alert = db.scalar(
                select(SecurityAlert).where(
                    SecurityAlert.tenant_id == tenant_id,
                    (SecurityAlert.id == ref) | (SecurityAlert.alert_code == ref),
                )
            )
            if alert is not None:
                exists = db.scalar(
                    select(IncidentAlert).where(
                        IncidentAlert.incident_id == incident.id,
                        IncidentAlert.alert_id == alert.id,
                    )
                )
                if exists is None:
                    db.add(
                        IncidentAlert(
                            tenant_id=tenant_id,
                            incident_id=incident.id,
                            alert_id=alert.id,
                            linked_by_user_id=actor_user_id,
                        )
                    )
                    db.add(
                        IncidentHistory(
                            tenant_id=tenant_id,
                            incident_id=incident.id,
                            actor_user_id=actor_user_id,
                            actor_email=actor_email,
                            action="alert_linked",
                            to_value=alert.alert_code,
                            detail=f"Linked alert {alert.alert_code}",
                        )
                    )

    db.commit()
    db.refresh(incident)
    return incident


def list_incidents(
    db: Session,
    *,
    tenant_id: str,
    page: int = 1,
    page_size: int = 20,
    status: str | None = None,
    severity: str | None = None,
    assigned_to: str | None = None,
    search: str | None = None,
) -> tuple[list[SecurityIncident], int]:
    filters: list[Any] = [SecurityIncident.tenant_id == tenant_id]
    if status and status != "all":
        filters.append(SecurityIncident.status == status.strip().lower())
    if severity and severity != "all":
        filters.append(SecurityIncident.severity == severity.strip().lower())
    if assigned_to and assigned_to != "all":
        if assigned_to == "unassigned":
            filters.append(SecurityIncident.assigned_to_user_id.is_(None))
        else:
            filters.append(SecurityIncident.assigned_to_user_id == assigned_to)
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        filters.append(
            SecurityIncident.incident_code.ilike(pattern)
            | SecurityIncident.title.ilike(pattern)
            | SecurityIncident.category.ilike(pattern)
            | SecurityIncident.description.ilike(pattern)
        )

    total = db.scalar(select(func.count(SecurityIncident.id)).where(*filters)) or 0
    rows = list(
        db.scalars(
            select(SecurityIncident)
            .where(*filters)
            .order_by(SecurityIncident.updated_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return rows, total


def get_incident_alert_counts(db: Session, *, tenant_id: str) -> dict[str, int]:
    rows = db.execute(
        select(IncidentAlert.incident_id, func.count(IncidentAlert.id))
        .where(IncidentAlert.tenant_id == tenant_id)
        .group_by(IncidentAlert.incident_id)
    ).all()
    return {str(r[0]): int(r[1]) for r in rows}


def get_incident_detail(
    db: Session,
    *,
    tenant_id: str,
    incident_ref: str,
) -> SecurityIncident | None:
    return db.execute(
        select(SecurityIncident)
        .options(
            joinedload(SecurityIncident.alert_links)
            .joinedload(IncidentAlert.alert)
            .joinedload(SecurityAlert.alert_events)
            .joinedload(AlertEvent.security_event),
            joinedload(SecurityIncident.notes),
            joinedload(SecurityIncident.history),
        )
        .where(
            SecurityIncident.tenant_id == tenant_id,
            (SecurityIncident.id == incident_ref) | (SecurityIncident.incident_code == incident_ref),
        )
    ).unique().scalar_one_or_none()


def get_incident_summary(db: Session, *, tenant_id: str) -> dict[str, Any]:
    total = db.scalar(
        select(func.count(SecurityIncident.id)).where(SecurityIncident.tenant_id == tenant_id)
    ) or 0
    open_cnt = db.scalar(
        select(func.count(SecurityIncident.id)).where(
            SecurityIncident.tenant_id == tenant_id,
            SecurityIncident.status.notin_(("resolved", "closed")),
        )
    ) or 0
    critical_cnt = db.scalar(
        select(func.count(SecurityIncident.id)).where(
            SecurityIncident.tenant_id == tenant_id,
            SecurityIncident.severity == "critical",
        )
    ) or 0
    by_status_rows = db.execute(
        select(SecurityIncident.status, func.count(SecurityIncident.id))
        .where(SecurityIncident.tenant_id == tenant_id)
        .group_by(SecurityIncident.status)
    ).all()
    return {
        "total_incidents": total,
        "open_incidents": open_cnt,
        "critical_incidents": critical_cnt,
        "by_status": {str(r[0]): int(r[1]) for r in by_status_rows},
    }


def link_alert_to_incident(
    db: Session,
    *,
    incident: SecurityIncident,
    alert_ref: str,
    actor_user_id: str | None,
    actor_email: str | None,
) -> tuple[bool, str | None]:
    alert = db.scalar(
        select(SecurityAlert).where(
            SecurityAlert.tenant_id == incident.tenant_id,
            (SecurityAlert.id == alert_ref) | (SecurityAlert.alert_code == alert_ref),
        )
    )
    if alert is None:
        return False, "Alert not found in your organization"
    exists = db.scalar(
        select(IncidentAlert).where(
            IncidentAlert.incident_id == incident.id,
            IncidentAlert.alert_id == alert.id,
        )
    )
    if exists is not None:
        return True, None

    db.add(
        IncidentAlert(
            tenant_id=incident.tenant_id,
            incident_id=incident.id,
            alert_id=alert.id,
            linked_by_user_id=actor_user_id,
        )
    )
    db.add(
        IncidentHistory(
            tenant_id=incident.tenant_id,
            incident_id=incident.id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action="alert_linked",
            to_value=alert.alert_code,
            detail=f"Linked alert {alert.alert_code}",
        )
    )
    incident.updated_at = _utcnow()
    db.add(incident)
    db.commit()
    return True, None


def update_incident_status(
    db: Session,
    *,
    incident: SecurityIncident,
    new_status: str,
    actor_user_id: str | None,
    actor_email: str | None,
    reason: str = "",
) -> tuple[bool, str | None]:
    target = new_status.strip().lower()
    if target not in VALID_INCIDENT_STATUSES:
        return False, f"Invalid incident status '{new_status}'"
    if target == incident.status:
        return True, None
    allowed = ALLOWED_INCIDENT_TRANSITIONS.get(incident.status, frozenset())
    if target not in allowed:
        return False, f"Cannot transition incident from '{incident.status}' to '{target}'"

    prev = incident.status
    now = _utcnow()
    incident.status = target
    if target == "resolved":
        incident.resolved_at = now
    elif target == "closed":
        incident.closed_at = now
    elif target == "investigating":
        incident.resolved_at = None
        incident.closed_at = None
    incident.updated_at = now

    detail = f"Status changed from {prev} to {target}"
    if reason.strip():
        detail = f"{detail}: {reason.strip()}"[:255]

    db.add(incident)
    db.add(
        IncidentHistory(
            tenant_id=incident.tenant_id,
            incident_id=incident.id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action="status_changed",
            from_value=prev,
            to_value=target,
            detail=detail,
        )
    )
    db.commit()
    db.refresh(incident)
    return True, None


def update_incident_severity(
    db: Session,
    *,
    incident: SecurityIncident,
    severity: str,
    actor_user_id: str | None,
    actor_email: str | None,
) -> tuple[bool, str | None]:
    sev = severity.strip().lower()
    if sev not in VALID_SEVERITIES:
        return False, f"Invalid severity '{severity}'"
    prev = incident.severity
    incident.severity = sev
    incident.updated_at = _utcnow()
    db.add(incident)
    db.add(
        IncidentHistory(
            tenant_id=incident.tenant_id,
            incident_id=incident.id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action="severity_changed",
            from_value=prev,
            to_value=sev,
            detail=f"Severity changed from {prev} to {sev}",
        )
    )
    db.commit()
    db.refresh(incident)
    return True, None


def assign_incident(
    db: Session,
    *,
    incident: SecurityIncident,
    assignee_user_id: str | None,
    actor_user_id: str | None,
    actor_email: str | None,
) -> tuple[bool, str | None]:
    prev_email = incident.assigned_to_email
    if assignee_user_id is None:
        incident.assigned_to_user_id = None
        incident.assigned_to_email = None
        incident.updated_at = _utcnow()
        db.add(incident)
        db.add(
            IncidentHistory(
                tenant_id=incident.tenant_id,
                incident_id=incident.id,
                actor_user_id=actor_user_id,
                actor_email=actor_email,
                action="unassigned",
                from_value=prev_email,
                detail="Incident unassigned",
            )
        )
        db.commit()
        db.refresh(incident)
        return True, None

    assignee = db.scalar(
        select(User).where(
            User.id == assignee_user_id,
            User.tenant_id == incident.tenant_id,
            User.is_active.is_(True),
        )
    )
    if assignee is None:
        return False, "Assignee not found in your organization"

    incident.assigned_to_user_id = assignee.id
    incident.assigned_to_email = assignee.email
    incident.updated_at = _utcnow()
    db.add(incident)
    db.add(
        IncidentHistory(
            tenant_id=incident.tenant_id,
            incident_id=incident.id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action="assigned",
            from_value=prev_email,
            to_value=assignee.email,
            detail=f"Incident assigned to {assignee.email}",
        )
    )
    db.commit()
    db.refresh(incident)
    return True, None


def add_incident_note(
    db: Session,
    *,
    incident: SecurityIncident,
    author_user_id: str | None,
    author_email: str,
    author_name: str,
    content: str,
) -> IncidentNote:
    note = IncidentNote(
        tenant_id=incident.tenant_id,
        incident_id=incident.id,
        author_user_id=author_user_id,
        author_email=author_email,
        author_name=author_name,
        content=content.strip(),
    )
    db.add(note)
    db.add(
        IncidentHistory(
            tenant_id=incident.tenant_id,
            incident_id=incident.id,
            actor_user_id=author_user_id,
            actor_email=author_email,
            action="note_added",
            detail=f"Investigation note added by {author_email}",
        )
    )
    incident.updated_at = _utcnow()
    db.add(incident)
    db.commit()
    db.refresh(note)
    return note


def add_incident_evidence(
    db: Session,
    *,
    incident: SecurityIncident,
    label: str,
    reference: str,
    evidence_type: str,
    actor_user_id: str | None,
    actor_email: str | None,
) -> SecurityIncident:
    refs = list(incident.evidence_refs or [])
    refs.append(
        {
            "label": label.strip()[:120],
            "reference": reference.strip()[:512],
            "type": evidence_type.strip()[:40],
            "added_by": actor_email or "system",
            "added_at": _utcnow().isoformat(),
        }
    )
    incident.evidence_refs = refs
    incident.updated_at = _utcnow()
    db.add(incident)
    db.add(
        IncidentHistory(
            tenant_id=incident.tenant_id,
            incident_id=incident.id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action="evidence_added",
            to_value=label.strip()[:160],
            detail=f"Evidence added: {label.strip()[:180]}",
        )
    )
    db.commit()
    db.refresh(incident)
    return incident
