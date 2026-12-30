"""Phase 10 Remediation, Risk Acceptance, Security Controls & Posture Dashboard services."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import uuid

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    AssetVulnerability,
    ControlAssessment,
    ExposureScore,
    ManagedAsset,
    RemediationHistory,
    RemediationTask,
    RiskAcceptanceHistory,
    RiskAcceptanceRequest,
    SecurityControl,
    SecurityFramework,
    Vulnerability,
)

TASK_STATUSES: frozenset[str] = frozenset(
    {"open", "assigned", "in_progress", "awaiting_verification", "completed", "overdue", "cancelled"}
)
CONTROL_STATUSES: frozenset[str] = frozenset(
    {"not_assessed", "implemented", "partially_implemented", "not_implemented", "not_applicable"}
)

# Curated, validated local subset of public security controls (no official certification claimed)
DEFAULT_FRAMEWORKS: tuple[dict[str, object], ...] = (
    {
        "code": "NIST-CSF-2.0-SUBSET",
        "name": "NIST Cybersecurity Framework 2.0 (Curated Subset)",
        "version": "2.0",
        "description": "Validated local subset of NIST CSF 2.0 controls for posture tracking. Not an official certification.",
        "controls": [
            ("ID.AM-01", "Identify - Asset Management", "Inventories of hardware managed by the organization are maintained."),
            ("ID.RA-01", "Identify - Risk Assessment", "Vulnerabilities in assets are identified, validated, and recorded."),
            ("PR.AA-01", "Protect - Identity & Access", "Identities and credentials for authorized users and services are managed."),
            ("PR.PS-02", "Protect - Platform Security", "Software is maintained, replaced, and removed commensurate with risk."),
            ("DE.CM-01", "Detect - Continuous Monitoring", "Networks and network services are monitored to find potentially adverse events."),
            ("RS.MA-01", "Respond - Incident Management", "The incident response plan is executed in coordination with relevant parties."),
        ],
    },
    {
        "code": "CIS-v8-SUBSET",
        "name": "CIS Critical Security Controls v8 (Curated Subset)",
        "version": "8.0",
        "description": "Validated local subset of CIS Controls v8. Subset coverage only.",
        "controls": [
            ("CIS-1.1", "Asset Inventory", "Establish and maintain detailed enterprise asset inventory."),
            ("CIS-7.1", "Vulnerability Management", "Establish and maintain a vulnerability management process."),
            ("CIS-8.2", "Audit Log Management", "Collect audit logs across enterprise assets."),
            ("CIS-17.1", "Incident Response", "Designate personnel to manage incident handling."),
        ],
    },
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _utc(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# --- Remediation ---
def list_remediation_tasks(
    db: Session, *, tenant_id: str, status_filter: str | None = None
) -> list[dict[str, object]]:
    preds = [RemediationTask.tenant_id == tenant_id]
    if status_filter and status_filter not in ("all", "overdue"):
        preds.append(RemediationTask.status == status_filter)
    rows = list(
        db.scalars(
            select(RemediationTask)
            .where(*preds)
            .order_by(RemediationTask.created_at.desc())
            .limit(100)
        )
    )
    now = _utcnow()
    out: list[dict[str, object]] = []
    for t in rows:
        is_overdue = (
            t.due_date is not None
            and _utc(t.due_date) < now
            and t.status not in ("completed", "cancelled")
        )
        effective_status = "overdue" if is_overdue else t.status
        if status_filter == "overdue" and not is_overdue:
            continue
        out.append(
            {
                "id": t.id,
                "task_code": t.task_code,
                "title": t.title,
                "description": t.description,
                "vulnerability_id": t.vulnerability_id,
                "asset_id": t.asset_id,
                "incident_id": t.incident_id,
                "assigned_to_email": t.assigned_to_email,
                "priority": t.priority,
                "status": effective_status,
                "is_overdue": is_overdue,
                "due_date": _utc(t.due_date).isoformat() if t.due_date else None,
                "verification_evidence": t.verification_evidence,
                "verified_by_email": t.verified_by_email,
                "verified_at": _utc(t.verified_at).isoformat() if t.verified_at else None,
                "created_at": _utc(t.created_at).isoformat(),
            }
        )
    return out


def create_remediation_task(
    db: Session,
    *,
    tenant_id: str,
    title: str,
    description: str = "",
    vulnerability_id: str | None = None,
    asset_id: str | None = None,
    incident_id: str | None = None,
    assigned_to_email: str | None = None,
    priority: str = "medium",
    due_date: datetime | None = None,
    actor_email: str,
) -> RemediationTask:
    now = _utcnow()
    task = RemediationTask(
        tenant_id=tenant_id,
        task_code=f"REM-{uuid.uuid4().hex[:8].upper()}",
        title=title.strip()[:200],
        description=description.strip()[:2000],
        vulnerability_id=vulnerability_id,
        asset_id=asset_id,
        incident_id=incident_id,
        assigned_to_email=assigned_to_email.strip()[:255] if assigned_to_email else None,
        priority=priority.strip().lower(),
        status="assigned" if assigned_to_email else "open",
        due_date=due_date,
        created_at=now,
        updated_at=now,
    )
    db.add(task)
    db.flush()
    db.add(
        RemediationHistory(
            tenant_id=tenant_id,
            task_id=task.id,
            actor_email=actor_email,
            from_status=None,
            to_status=task.status,
            note="Remediation task created",
            created_at=now,
        )
    )
    db.commit()
    db.refresh(task)
    return task


def update_remediation_status(
    db: Session,
    *,
    tenant_id: str,
    task_id: str,
    new_status: str,
    note: str,
    actor_email: str,
) -> RemediationTask | None:
    if new_status not in TASK_STATUSES:
        raise ValueError(f"Invalid status '{new_status}'.")
    task = db.scalar(
        select(RemediationTask).where(
            RemediationTask.tenant_id == tenant_id,
            or_(RemediationTask.id == task_id, RemediationTask.task_code == task_id),
        )
    )
    if not task:
        return None
    old = task.status
    task.status = new_status
    task.updated_at = _utcnow()
    db.add(
        RemediationHistory(
            tenant_id=tenant_id,
            task_id=task.id,
            actor_email=actor_email,
            from_status=old,
            to_status=new_status,
            note=note.strip()[:255],
            created_at=_utcnow(),
        )
    )
    # Note: completing a task does NOT automatically mark the vulnerability as verified.
    db.commit()
    db.refresh(task)
    return task


def verify_remediation_task(
    db: Session,
    *,
    tenant_id: str,
    task_id: str,
    evidence: str,
    verifier_email: str,
) -> RemediationTask | None:
    if not evidence.strip():
        raise ValueError("Verification evidence is required.")
    task = db.scalar(
        select(RemediationTask).where(
            RemediationTask.tenant_id == tenant_id,
            or_(RemediationTask.id == task_id, RemediationTask.task_code == task_id),
        )
    )
    if not task:
        return None
    old = task.status
    now = _utcnow()
    task.status = "completed"
    task.verification_evidence = evidence.strip()[:2000]
    task.verified_by_email = verifier_email
    task.verified_at = now
    task.updated_at = now
    db.add(
        RemediationHistory(
            tenant_id=tenant_id,
            task_id=task.id,
            actor_email=verifier_email,
            from_status=old,
            to_status="completed",
            note="Verified with supporting evidence",
            created_at=now,
        )
    )
    db.commit()
    db.refresh(task)
    return task


# --- Risk Acceptance (Separation of Duties + Expiration) ---
def list_risk_acceptances(db: Session, *, tenant_id: str) -> list[RiskAcceptanceRequest]:
    now = _utcnow()
    rows = list(
        db.scalars(
            select(RiskAcceptanceRequest)
            .where(RiskAcceptanceRequest.tenant_id == tenant_id)
            .order_by(RiskAcceptanceRequest.created_at.desc())
            .limit(100)
        )
    )
    changed = False
    for r in rows:
        if r.status == "approved" and _utc(r.expires_at) < now:
            r.status = "expired"
            db.add(
                RiskAcceptanceHistory(
                    tenant_id=tenant_id,
                    request_id=r.id,
                    actor_email="system",
                    action="expired",
                    from_status="approved",
                    to_status="expired",
                    comment="Acceptance window expired automatically.",
                    created_at=now,
                )
            )
            changed = True
    if changed:
        db.commit()
    return rows


def create_risk_acceptance(
    db: Session,
    *,
    tenant_id: str,
    title: str,
    business_justification: str,
    compensating_controls: str,
    risk_owner_email: str,
    asset_id: str | None,
    vulnerability_id: str | None,
    expires_days: int,
    requester_user_id: str,
    requester_email: str,
) -> RiskAcceptanceRequest:
    now = _utcnow()
    req = RiskAcceptanceRequest(
        tenant_id=tenant_id,
        acceptance_code=f"RAC-{uuid.uuid4().hex[:8].upper()}",
        title=title.strip()[:200],
        business_justification=business_justification.strip()[:2000],
        compensating_controls=compensating_controls.strip()[:2000],
        asset_id=asset_id,
        vulnerability_id=vulnerability_id,
        risk_owner_email=risk_owner_email.strip()[:255],
        requested_by_user_id=requester_user_id,
        requested_by_email=requester_email,
        status="pending",
        expires_at=now + timedelta(days=max(1, min(expires_days, 365))),
        created_at=now,
        updated_at=now,
    )
    db.add(req)
    db.flush()
    db.add(
        RiskAcceptanceHistory(
            tenant_id=tenant_id,
            request_id=req.id,
            actor_email=requester_email,
            action="requested",
            from_status=None,
            to_status="pending",
            comment="Risk acceptance request submitted",
            created_at=now,
        )
    )
    db.commit()
    db.refresh(req)
    return req


def decide_risk_acceptance(
    db: Session,
    *,
    tenant_id: str,
    request_id: str,
    decision: str,
    reason: str,
    approver_user_id: str,
    approver_email: str,
) -> RiskAcceptanceRequest | None:
    if decision not in ("approve", "reject", "revoke"):
        raise ValueError("decision must be 'approve', 'reject', or 'revoke'.")
    req = db.scalar(
        select(RiskAcceptanceRequest).where(
            RiskAcceptanceRequest.tenant_id == tenant_id,
            or_(RiskAcceptanceRequest.id == request_id, RiskAcceptanceRequest.acceptance_code == request_id),
        )
    )
    if not req:
        return None
    # Enforce separation of duties
    if decision == "approve" and req.requested_by_user_id == approver_user_id:
        raise PermissionError("Separation of duties violation: requester cannot approve their own risk acceptance.")
    old = req.status
    new_status = "approved" if decision == "approve" else "rejected" if decision == "reject" else "revoked"
    now = _utcnow()
    req.status = new_status
    req.approved_by_user_id = approver_user_id
    req.approved_by_email = approver_email
    req.decision_reason = reason.strip()[:1000]
    req.decided_at = now
    req.updated_at = now
    db.add(
        RiskAcceptanceHistory(
            tenant_id=tenant_id,
            request_id=req.id,
            actor_email=approver_email,
            action=decision,
            from_status=old,
            to_status=new_status,
            comment=reason.strip()[:255],
            created_at=now,
        )
    )
    db.commit()
    db.refresh(req)
    return req


# --- Security Controls ---
def bootstrap_default_frameworks(db: Session, *, tenant_id: str) -> dict[str, int]:
    fw_created = 0
    ctrl_created = 0
    for fw_spec in DEFAULT_FRAMEWORKS:
        code = str(fw_spec["code"])
        fw = db.scalar(
            select(SecurityFramework).where(SecurityFramework.tenant_id == tenant_id, SecurityFramework.code == code)
        )
        if not fw:
            fw = SecurityFramework(
                tenant_id=tenant_id,
                code=code,
                name=str(fw_spec["name"]),
                version=str(fw_spec["version"]),
                description=str(fw_spec["description"]),
                created_at=_utcnow(),
            )
            db.add(fw)
            db.flush()
            fw_created += 1
        controls = fw_spec["controls"]
        if isinstance(controls, list):
            for cref, fam, title in controls:
                exists = db.scalar(
                    select(SecurityControl).where(
                        SecurityControl.tenant_id == tenant_id,
                        SecurityControl.control_ref == cref,
                    )
                )
                if not exists:
                    db.add(
                        SecurityControl(
                            tenant_id=tenant_id,
                            framework_id=fw.id,
                            control_ref=cref,
                            family=fam,
                            title=title,
                            description=title,
                            implementation_status="not_assessed",
                            evidence_refs=[],
                            updated_at=_utcnow(),
                        )
                    )
                    ctrl_created += 1
    db.commit()
    return {"frameworks_created": fw_created, "controls_created": ctrl_created}


def list_controls(db: Session, *, tenant_id: str) -> list[dict[str, object]]:
    fws = {
        fw.id: fw
        for fw in db.scalars(select(SecurityFramework).where(SecurityFramework.tenant_id == tenant_id))
    }
    ctrls = list(
        db.scalars(
            select(SecurityControl)
            .where(SecurityControl.tenant_id == tenant_id)
            .order_by(SecurityControl.control_ref.asc())
        )
    )
    return [
        {
            "id": c.id,
            "control_ref": c.control_ref,
            "framework_code": fws[c.framework_id].code if c.framework_id in fws else "unknown",
            "framework_name": fws[c.framework_id].name if c.framework_id in fws else "unknown",
            "family": c.family,
            "title": c.title,
            "implementation_status": c.implementation_status,
            "owner_email": c.owner_email,
            "evidence_refs": c.evidence_refs,
            "assessed_at": _utc(c.assessed_at).isoformat() if c.assessed_at else None,
        }
        for c in ctrls
    ]


def assess_control(
    db: Session,
    *,
    tenant_id: str,
    control_id: str,
    status: str,
    notes: str,
    evidence_refs: list[str],
    assessor_email: str,
) -> SecurityControl | None:
    if status not in CONTROL_STATUSES:
        raise ValueError(f"Invalid control status '{status}'.")
    ctrl = db.scalar(
        select(SecurityControl).where(
            SecurityControl.tenant_id == tenant_id,
            or_(SecurityControl.id == control_id, SecurityControl.control_ref == control_id),
        )
    )
    if not ctrl:
        return None
    now = _utcnow()
    ctrl.implementation_status = status
    ctrl.evidence_refs = evidence_refs[:20]
    ctrl.assessed_at = now
    ctrl.updated_at = now
    db.add(
        ControlAssessment(
            tenant_id=tenant_id,
            control_id=ctrl.id,
            assessor_email=assessor_email,
            status=status,
            notes=notes.strip()[:2000],
            evidence_refs=evidence_refs[:20],
            assessed_at=now,
        )
    )
    db.commit()
    db.refresh(ctrl)
    return ctrl


# --- Security Posture Dashboard ---
def get_posture_dashboard(db: Session, *, tenant_id: str) -> dict[str, object]:
    now = _utcnow()
    total_assets = int(
        db.scalar(select(func.count(ManagedAsset.id)).where(ManagedAsset.tenant_id == tenant_id, ManagedAsset.status != "archived")) or 0
    )
    critical_assets = int(
        db.scalar(
            select(func.count(ManagedAsset.id)).where(
                ManagedAsset.tenant_id == tenant_id,
                ManagedAsset.criticality == "critical",
                ManagedAsset.status != "archived",
            )
        )
        or 0
    )
    assets_with_vulns = int(
        db.scalar(
            select(func.count(func.distinct(AssetVulnerability.asset_id))).where(
                AssetVulnerability.tenant_id == tenant_id
            )
        )
        or 0
    )
    open_vulns = int(
        db.scalar(
            select(func.count(Vulnerability.id)).where(
                Vulnerability.tenant_id == tenant_id,
                Vulnerability.status.in_(("open", "triage", "in_progress", "reopened")),
            )
        )
        or 0
    )
    critical_vulns = int(
        db.scalar(
            select(func.count(Vulnerability.id)).where(
                Vulnerability.tenant_id == tenant_id,
                Vulnerability.severity == "critical",
                Vulnerability.status.in_(("open", "triage", "in_progress", "reopened")),
            )
        )
        or 0
    )
    known_exploited = int(
        db.scalar(
            select(func.count(Vulnerability.id)).where(
                Vulnerability.tenant_id == tenant_id,
                Vulnerability.known_exploited.is_(True),
            )
        )
        or 0
    )
    tasks = list(db.scalars(select(RemediationTask).where(RemediationTask.tenant_id == tenant_id)))
    overdue_tasks = sum(
        1 for t in tasks if t.due_date and _utc(t.due_date) < now and t.status not in ("completed", "cancelled")
    )
    completed_tasks = sum(1 for t in tasks if t.status == "completed")
    rem_completion_rate = round((completed_tasks / len(tasks)) * 100, 1) if tasks else None

    active_acceptances = int(
        db.scalar(
            select(func.count(RiskAcceptanceRequest.id)).where(
                RiskAcceptanceRequest.tenant_id == tenant_id,
                RiskAcceptanceRequest.status == "approved",
                RiskAcceptanceRequest.expires_at >= now,
            )
        )
        or 0
    )
    controls_total = int(
        db.scalar(select(func.count(SecurityControl.id)).where(SecurityControl.tenant_id == tenant_id)) or 0
    )
    controls_assessed = int(
        db.scalar(
            select(func.count(SecurityControl.id)).where(
                SecurityControl.tenant_id == tenant_id,
                SecurityControl.implementation_status != "not_assessed",
            )
        )
        or 0
    )
    top_exposed = list(
        db.execute(
            select(ExposureScore, ManagedAsset.asset_ref, ManagedAsset.name)
            .join(ManagedAsset, ManagedAsset.id == ExposureScore.asset_id)
            .where(ExposureScore.tenant_id == tenant_id)
            .order_by(ExposureScore.score.desc())
            .limit(10)
        )
    )
    return {
        "kpis": {
            "total_assets": total_assets,
            "critical_assets": critical_assets,
            "assets_with_vulnerabilities": assets_with_vulns,
            "open_vulnerabilities": open_vulns,
            "critical_vulnerabilities": critical_vulns,
            "known_exploited_vulnerabilities": known_exploited,
            "overdue_remediation_tasks": overdue_tasks,
            "remediation_completion_rate": rem_completion_rate,
            "active_risk_acceptances": active_acceptances,
            "controls_assessed": controls_assessed,
            "controls_total": controls_total,
            "control_assessment_coverage_pct": round((controls_assessed / controls_total) * 100, 1) if controls_total else None,
        },
        "top_exposed_assets": [
            {
                "asset_id": es.asset_id,
                "asset_ref": ref,
                "name": name,
                "score": es.score,
                "exposure_level": es.exposure_level,
            }
            for es, ref, name in top_exposed
        ],
        "has_data": (total_assets + open_vulns + controls_total) > 0,
    }
