"""Phase 7 Controlled Response Action Framework with strict allowlist, approval checks, dry-run, and provider interface."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
import secrets
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.core.config import settings
from app.db.models import (
    ApprovalHistory,
    ResponseAction,
    ResponseExecutionLog,
    SecurityAlert,
    SecurityIncident,
)
from app.services.approvals import create_approval_request, validate_approval_for_execution
from app.services.incidents import (
    add_incident_note,
    assign_incident,
    create_incident,
    update_incident_severity,
    update_incident_status,
)
from app.services.risk import calculate_alert_risk_score
from app.services.threat_intel import create_indicator, get_threat_intel_provider


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _new_action_code() -> str:
    return f"ACT-{secrets.token_hex(4).upper()}"


@dataclass(frozen=True)
class ActionDefinition:
    action_type: str
    description: str
    is_external: bool
    requires_approval: bool
    default_risk_level: str


# Strict allowlist registry — unknown action types are rejected immediately
ACTION_REGISTRY: dict[str, ActionDefinition] = {
    "create_incident": ActionDefinition(
        "create_incident", "Create a new security incident from context/alert", False, False, "low"
    ),
    "assign_incident": ActionDefinition(
        "assign_incident", "Assign an incident owner", False, False, "low"
    ),
    "update_incident_severity": ActionDefinition(
        "update_incident_severity", "Update incident severity", False, False, "low"
    ),
    "update_incident_status": ActionDefinition(
        "update_incident_status", "Transition incident status", False, False, "low"
    ),
    "add_incident_note": ActionDefinition(
        "add_incident_note", "Add an investigation note to an incident", False, False, "low"
    ),
    "enrich_ip_indicator": ActionDefinition(
        "enrich_ip_indicator", "Create/enrich an IP indicator using configured TI provider", False, False, "low"
    ),
    "enrich_domain_indicator": ActionDefinition(
        "enrich_domain_indicator", "Create/enrich a domain indicator using configured TI provider", False, False, "low"
    ),
    "recalculate_risk_score": ActionDefinition(
        "recalculate_risk_score", "Recalculate deterministic alert risk score", False, False, "low"
    ),
    "request_approval": ActionDefinition(
        "request_approval", "Create a human approval request for a sensitive action", False, False, "medium"
    ),
    "block_ip": ActionDefinition(
        "block_ip", "Block an IP address via configured firewall/EDR integration", True, True, "high"
    ),
    "disable_user": ActionDefinition(
        "disable_user", "Disable or contain a user account via configured IdP integration", True, True, "critical"
    ),
    "isolate_endpoint": ActionDefinition(
        "isolate_endpoint", "Isolate an endpoint via configured EDR integration", True, True, "critical"
    ),
    "modify_firewall": ActionDefinition(
        "modify_firewall", "Modify firewall rules via configured integration", True, True, "critical"
    ),
    "revoke_sessions": ActionDefinition(
        "revoke_sessions", "Revoke active user sessions via configured IdP integration", True, True, "high"
    ),
    "external_containment": ActionDefinition(
        "external_containment", "Execute configured external containment action", True, True, "high"
    ),
}


def validate_action_type(action_type: str) -> ActionDefinition:
    norm = action_type.strip().lower()
    defn = ACTION_REGISTRY.get(norm)
    if defn is None:
        raise ValueError(f"Unsupported or disallowed action type: '{action_type}'")
    return defn


class BaseResponseProvider(ABC):
    """Interface for future real external containment providers (EDR/Firewall/IdP)."""

    @property
    @abstractmethod
    def provider_name(self) -> str: ...

    @abstractmethod
    def is_configured(self) -> bool: ...

    @abstractmethod
    def execute(self, action_type: str, target_id: str, parameters: dict[str, object]) -> dict[str, object]: ...


class UnconfiguredResponseProvider(BaseResponseProvider):
    @property
    def provider_name(self) -> str:
        return "none"

    def is_configured(self) -> bool:
        return False

    def execute(self, action_type: str, target_id: str, parameters: dict[str, object]) -> dict[str, object]:
        raise RuntimeError(
            "No external response provider is configured. External containment actions cannot be executed."
        )


def get_response_provider() -> BaseResponseProvider:
    _ = settings.SOAR_RESPONSE_PROVIDER
    return UnconfiguredResponseProvider()


def _log(db: Session, action: ResponseAction, level: str, message: str, detail: dict[str, object] | None = None) -> None:
    db.add(
        ResponseExecutionLog(
            tenant_id=action.tenant_id,
            response_action_id=action.id,
            level=level,
            message=message[:255],
            detail=detail or {},
        )
    )


def execute_response_action(
    db: Session,
    *,
    tenant_id: str,
    action_type: str,
    target_type: str,
    target_id: str,
    parameters: dict[str, object] | None,
    actor_user_id: str,
    actor_email: str,
    dry_run: bool = False,
    approval_request_id: str | None = None,
    idempotency_key: str | None = None,
    execution_id: str | None = None,
    provider: BaseResponseProvider | None = None,
) -> ResponseAction:
    """Validate, authorize, and execute a controlled response action with audit logging."""
    defn = validate_action_type(action_type)
    params = parameters or {}
    idem_key = idempotency_key or f"{tenant_id}:{defn.action_type}:{target_id}:{secrets.token_hex(8)}"

    # Idempotency check
    existing = db.scalar(
        select(ResponseAction).where(
            ResponseAction.tenant_id == tenant_id,
            ResponseAction.idempotency_key == idem_key,
        )
    )
    if existing is not None:
        return existing

    active_provider = provider or get_response_provider()
    record = ResponseAction(
        action_code=_new_action_code(),
        tenant_id=tenant_id,
        action_type=defn.action_type,
        target_type=target_type.strip() or "entity",
        target_id=target_id.strip(),
        parameters=params,
        status="pending_approval" if defn.requires_approval and not dry_run else "dry_run",
        dry_run=dry_run,
        provider=active_provider.provider_name if defn.is_external else "builtin",
        idempotency_key=idem_key,
        approval_request_id=approval_request_id,
        execution_id=execution_id,
        requested_by_user_id=actor_user_id,
        requested_by_email=actor_email,
    )
    db.add(record)
    db.flush()
    _log(db, record, "info", f"Action {defn.action_type} initiated (dry_run={dry_run})")

    # Dry-run validates without mutating state or claiming execution
    if dry_run:
        record.status = "dry_run"
        record.executed_at = _utcnow()
        record.result = {
            "dry_run": True,
            "action_type": defn.action_type,
            "target_id": target_id,
            "requires_approval": defn.requires_approval,
            "external_provider_configured": active_provider.is_configured() if defn.is_external else True,
            "note": "Validation passed. No changes were executed.",
        }
        _log(db, record, "info", "Dry-run validation completed; no action executed.")
        db.commit()
        db.refresh(record)
        return record

    # Sensitive/external actions require valid, non-expired human approval
    approved_req = None
    if defn.requires_approval:
        approved_req, err = validate_approval_for_execution(
            db,
            tenant_id=tenant_id,
            approval_request_id=approval_request_id,
            expected_action_type=defn.action_type,
        )
        if err or approved_req is None:
            record.status = "pending_approval" if not approval_request_id else "rejected"
            record.error_message = err or "Approval validation failed"
            _log(db, record, "warning", record.error_message)
            db.commit()
            db.refresh(record)
            return record

    try:
        if defn.is_external:
            if not active_provider.is_configured():
                record.status = "unavailable"
                record.error_message = (
                    "No external response provider is configured. Set SOAR_RESPONSE_PROVIDER in backend/.env."
                )
                _log(db, record, "warning", record.error_message)
                db.commit()
                db.refresh(record)
                return record
            result = active_provider.execute(defn.action_type, target_id, params)
            record.result = result
            record.status = "completed"
        else:
            record.result = _execute_builtin_action(
                db,
                tenant_id=tenant_id,
                action_type=defn.action_type,
                target_id=target_id,
                parameters=params,
                actor_user_id=actor_user_id,
                actor_email=actor_email,
                execution_id=execution_id,
            )
            record.status = "completed"

        record.executed_at = _utcnow()
        if approved_req is not None:
            approved_req.status = "executed"
            approved_req.updated_at = _utcnow()
            db.add(approved_req)
            db.add(
                ApprovalHistory(
                    tenant_id=tenant_id,
                    approval_request_id=approved_req.id,
                    actor_user_id=actor_user_id,
                    actor_email=actor_email,
                    action="executed",
                    from_status="approved",
                    to_status="executed",
                    comment=f"Executed action {record.action_code}",
                )
            )
        _log(db, record, "info", f"Action {defn.action_type} completed successfully.")
    except Exception as exc:
        record.status = "failed"
        record.error_message = str(exc)[:255] or type(exc).__name__
        _log(db, record, "error", f"Action failed: {record.error_message}")

    db.commit()
    db.refresh(record)
    return record


def _execute_builtin_action(
    db: Session,
    *,
    tenant_id: str,
    action_type: str,
    target_id: str,
    parameters: dict[str, object],
    actor_user_id: str,
    actor_email: str,
    execution_id: str | None,
) -> dict[str, object]:
    if action_type == "create_incident":
        title = str(parameters.get("title") or f"Incident for {target_id or 'alert'}")
        inc = create_incident(
            db,
            tenant_id=tenant_id,
            title=title,
            description=str(parameters.get("description") or ""),
            severity=str(parameters.get("severity") or "medium"),
            priority=str(parameters.get("priority") or "p3"),
            category=str(parameters.get("category") or "general"),
            alert_refs=[str(target_id)] if target_id else [],
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )
        return {"incident_id": inc.id, "incident_code": inc.incident_code}

    if action_type == "assign_incident":
        inc = _require_incident(db, tenant_id, target_id)
        assignee_id = parameters.get("assignee_user_id")
        ok, err = assign_incident(
            db,
            incident=inc,
            assignee_user_id=str(assignee_id) if assignee_id else None,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )
        if not ok:
            raise ValueError(err or "Assignment failed")
        return {"incident_code": inc.incident_code, "assigned_to_email": inc.assigned_to_email}

    if action_type == "update_incident_severity":
        inc = _require_incident(db, tenant_id, target_id)
        ok, err = update_incident_severity(
            db,
            incident=inc,
            severity=str(parameters.get("severity") or "high"),
            actor_user_id=actor_user_id,
            actor_email=actor_email,
        )
        if not ok:
            raise ValueError(err or "Severity update failed")
        return {"incident_code": inc.incident_code, "severity": inc.severity}

    if action_type == "update_incident_status":
        inc = _require_incident(db, tenant_id, target_id)
        ok, err = update_incident_status(
            db,
            incident=inc,
            new_status=str(parameters.get("status") or "triage"),
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            reason=str(parameters.get("reason") or "SOAR playbook action"),
        )
        if not ok:
            raise ValueError(err or "Status transition failed")
        return {"incident_code": inc.incident_code, "status": inc.status}

    if action_type == "add_incident_note":
        inc = _require_incident(db, tenant_id, target_id)
        content = str(parameters.get("content") or "").strip()
        if not content:
            raise ValueError("Note content cannot be empty")
        note = add_incident_note(
            db,
            incident=inc,
            author_user_id=actor_user_id,
            author_email=actor_email,
            author_name=actor_email,
            content=content,
        )
        return {"incident_code": inc.incident_code, "note_id": note.id}

    if action_type == "recalculate_risk_score":
        alert = db.scalar(
            select(SecurityAlert).where(
                SecurityAlert.tenant_id == tenant_id,
                (SecurityAlert.id == target_id) | (SecurityAlert.alert_code == target_id),
            )
        )
        if alert is None:
            raise ValueError(f"Alert '{target_id}' not found in your organization")
        rs = calculate_alert_risk_score(
            db,
            alert=alert,
            reason="soar_action",
            triggered_by_user_id=actor_user_id,
        )
        return {"alert_code": alert.alert_code, "score": rs.score, "risk_level": rs.risk_level}

    if action_type in ("enrich_ip_indicator", "enrich_domain_indicator"):
        ti_provider = get_threat_intel_provider()
        itype = "ip" if action_type == "enrich_ip_indicator" else "domain"
        lookup = ti_provider.lookup_indicator(itype, target_id) if ti_provider.is_configured() else None
        if parameters.get("create_if_missing") and target_id:
            ind = create_indicator(
                db,
                tenant_id=tenant_id,
                actor_user_id=actor_user_id,
                indicator_type=itype,
                value=target_id,
                threat_category=str(parameters.get("threat_category") or "suspicious"),
                severity=str(parameters.get("severity") or "medium"),
                confidence=int(parameters.get("confidence") or 60),
                source=ti_provider.provider_name if ti_provider.is_configured() else "SOAR Enrichment",
                description=str(parameters.get("description") or f"Enriched via {action_type}"),
            )
            return {
                "indicator_id": ind.id,
                "provider_configured": ti_provider.is_configured(),
                "external_result": lookup,
            }
        return {
            "indicator_type": itype,
            "value": target_id,
            "provider_configured": ti_provider.is_configured(),
            "external_result": lookup,
            "note": (
                "External TI lookup completed."
                if ti_provider.is_configured()
                else "No external TI provider configured; local enrichment only."
            ),
        }

    if action_type == "request_approval":
        req_action = str(parameters.get("requested_action_type") or "external_containment")
        req_defn = validate_action_type(req_action)
        apr = create_approval_request(
            db,
            tenant_id=tenant_id,
            action_type=req_defn.action_type,
            target_type=str(parameters.get("target_type") or "entity"),
            target_id=str(parameters.get("target_id") or target_id),
            parameters=parameters.get("action_parameters") if isinstance(parameters.get("action_parameters"), dict) else {},  # type: ignore[arg-type]
            reason=str(parameters.get("reason") or f"Approval requested for {req_defn.action_type}"),
            risk_level=str(parameters.get("risk_level") or req_defn.default_risk_level),
            requested_by_user_id=actor_user_id,
            requested_by_email=actor_email,
            execution_id=execution_id,
        )
        return {"approval_request_id": apr.id, "approval_code": apr.approval_code, "status": apr.status}

    raise ValueError(f"Unhandled builtin action: {action_type}")


def _require_incident(db: Session, tenant_id: str, incident_ref: str) -> SecurityIncident:
    inc = db.scalar(
        select(SecurityIncident).where(
            SecurityIncident.tenant_id == tenant_id,
            (SecurityIncident.id == incident_ref) | (SecurityIncident.incident_code == incident_ref),
        )
    )
    if inc is None:
        raise ValueError(f"Incident '{incident_ref}' not found in your organization")
    return inc


def list_response_actions(
    db: Session,
    *,
    tenant_id: str,
    status: str | None = None,
    limit: int = 50,
) -> list[ResponseAction]:
    filters: list[Any] = [ResponseAction.tenant_id == tenant_id]
    if status and status != "all":
        filters.append(ResponseAction.status == status.strip().lower())
    return list(
        db.scalars(
            select(ResponseAction)
            .options(joinedload(ResponseAction.logs))
            .where(*filters)
            .order_by(ResponseAction.created_at.desc())
            .limit(max(1, min(200, limit)))
        ).unique()
    )


def get_response_summary(db: Session, *, tenant_id: str) -> dict[str, Any]:
    rows = db.execute(
        select(ResponseAction.status, func.count(ResponseAction.id))
        .where(ResponseAction.tenant_id == tenant_id)
        .group_by(ResponseAction.status)
    ).all()
    by_status = {str(r[0]): int(r[1]) for r in rows}
    provider = get_response_provider()
    return {
        "total_actions": sum(by_status.values()),
        "completed": by_status.get("completed", 0),
        "pending_approval": by_status.get("pending_approval", 0),
        "failed": by_status.get("failed", 0),
        "dry_run": by_status.get("dry_run", 0),
        "unavailable": by_status.get("unavailable", 0),
        "external_provider": provider.provider_name,
        "external_provider_configured": provider.is_configured(),
        "registered_actions": [
            {
                "action_type": d.action_type,
                "description": d.description,
                "is_external": d.is_external,
                "requires_approval": d.requires_approval,
                "default_risk_level": d.default_risk_level,
            }
            for d in ACTION_REGISTRY.values()
        ],
    }
