"""Phase 7 SOAR Playbook Engine: CRUD, versioning, trigger matching, sequential execution, conditions, approval pauses/resumes."""

from datetime import datetime, timezone
import secrets
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.db.models import (
    PlaybookExecution,
    PlaybookExecutionStep,
    PlaybookVersion,
    SoarPlaybook,
)
from app.services.approvals import create_approval_request
from app.services.response import (
    ACTION_REGISTRY,
    BaseResponseProvider,
    execute_response_action,
    validate_action_type,
)

VALID_TRIGGER_TYPES = ("manual", "alert", "event", "incident")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _new_execution_code() -> str:
    return f"RUN-{secrets.token_hex(4).upper()}"


def validate_steps(steps: list[dict[str, object]]) -> list[dict[str, object]]:
    if not steps:
        raise ValueError("Playbook must define at least one step")
    validated: list[dict[str, object]] = []
    for idx, step in enumerate(steps):
        action_type = str(step.get("action_type") or "").strip().lower()
        validate_action_type(action_type)
        validated.append(
            {
                "name": str(step.get("name") or f"Step {idx + 1}: {action_type}")[:160],
                "action_type": action_type,
                "parameters": step.get("parameters") if isinstance(step.get("parameters"), dict) else {},
                "condition": step.get("condition") if isinstance(step.get("condition"), dict) else None,
            }
        )
    return validated


def _snapshot_version(db: Session, pb: SoarPlaybook, actor_user_id: str | None) -> None:
    db.add(
        PlaybookVersion(
            tenant_id=pb.tenant_id,
            playbook_id=pb.id,
            version=pb.version,
            name=pb.name,
            trigger_type=pb.trigger_type,
            trigger_severities=pb.trigger_severities or [],
            trigger_categories=pb.trigger_categories or [],
            trigger_conditions=pb.trigger_conditions or {},
            steps=pb.steps or [],
            requires_approval=pb.requires_approval,
            timeout_seconds=pb.timeout_seconds,
            max_retries=pb.max_retries,
            changed_by_user_id=actor_user_id,
        )
    )


def create_playbook(
    db: Session,
    *,
    tenant_id: str,
    actor_user_id: str,
    playbook_code: str,
    name: str,
    description: str,
    trigger_type: str,
    trigger_severities: list[str],
    trigger_categories: list[str],
    trigger_conditions: dict[str, object],
    steps: list[dict[str, object]],
    requires_approval: bool = False,
    timeout_seconds: int = 30,
    max_retries: int = 1,
    is_enabled: bool = True,
) -> SoarPlaybook:
    tt = trigger_type.strip().lower()
    if tt not in VALID_TRIGGER_TYPES:
        raise ValueError(f"trigger_type must be one of: {', '.join(VALID_TRIGGER_TYPES)}")
    clean_steps = validate_steps(steps)

    pb = SoarPlaybook(
        tenant_id=tenant_id,
        playbook_code=playbook_code.strip().upper(),
        name=name.strip(),
        description=description.strip(),
        is_enabled=is_enabled,
        version=1,
        trigger_type=tt,
        trigger_severities=[s.strip().lower() for s in trigger_severities],
        trigger_categories=[c.strip().lower() for c in trigger_categories],
        trigger_conditions=trigger_conditions,
        steps=clean_steps,
        requires_approval=requires_approval,
        timeout_seconds=max(5, min(300, timeout_seconds)),
        max_retries=max(0, min(5, max_retries)),
        created_by_user_id=actor_user_id,
        updated_by_user_id=actor_user_id,
    )
    db.add(pb)
    db.flush()
    _snapshot_version(db, pb, actor_user_id)
    db.commit()
    db.refresh(pb)
    return pb


def update_playbook(
    db: Session,
    *,
    pb: SoarPlaybook,
    actor_user_id: str,
    updates: dict[str, Any],
) -> SoarPlaybook:
    if "trigger_type" in updates and updates["trigger_type"] is not None:
        tt = str(updates["trigger_type"]).strip().lower()
        if tt not in VALID_TRIGGER_TYPES:
            raise ValueError(f"trigger_type must be one of: {', '.join(VALID_TRIGGER_TYPES)}")
        pb.trigger_type = tt
    if "steps" in updates and updates["steps"] is not None:
        pb.steps = validate_steps(updates["steps"])
    if "name" in updates and updates["name"] is not None:
        pb.name = str(updates["name"]).strip()
    if "description" in updates and updates["description"] is not None:
        pb.description = str(updates["description"]).strip()
    if "trigger_severities" in updates and updates["trigger_severities"] is not None:
        pb.trigger_severities = [str(s).strip().lower() for s in updates["trigger_severities"]]
    if "trigger_categories" in updates and updates["trigger_categories"] is not None:
        pb.trigger_categories = [str(c).strip().lower() for c in updates["trigger_categories"]]
    if "trigger_conditions" in updates and updates["trigger_conditions"] is not None:
        pb.trigger_conditions = dict(updates["trigger_conditions"])
    if "requires_approval" in updates and updates["requires_approval"] is not None:
        pb.requires_approval = bool(updates["requires_approval"])
    if "timeout_seconds" in updates and updates["timeout_seconds"] is not None:
        pb.timeout_seconds = max(5, min(300, int(updates["timeout_seconds"])))
    if "max_retries" in updates and updates["max_retries"] is not None:
        pb.max_retries = max(0, min(5, int(updates["max_retries"])))
    if "is_enabled" in updates and updates["is_enabled"] is not None:
        pb.is_enabled = bool(updates["is_enabled"])

    pb.version += 1
    pb.updated_by_user_id = actor_user_id
    pb.updated_at = _utcnow()
    db.add(pb)
    _snapshot_version(db, pb, actor_user_id)
    db.commit()
    db.refresh(pb)
    return pb


def list_playbooks(db: Session, *, tenant_id: str) -> list[SoarPlaybook]:
    return list(
        db.scalars(
            select(SoarPlaybook)
            .where(SoarPlaybook.tenant_id == tenant_id)
            .order_by(SoarPlaybook.updated_at.desc())
        )
    )


def get_playbook(db: Session, *, tenant_id: str, playbook_ref: str) -> SoarPlaybook | None:
    return db.execute(
        select(SoarPlaybook)
        .options(joinedload(SoarPlaybook.versions))
        .where(
            SoarPlaybook.tenant_id == tenant_id,
            (SoarPlaybook.id == playbook_ref) | (SoarPlaybook.playbook_code == playbook_ref),
        )
    ).unique().scalar_one_or_none()


def matches_trigger(pb: SoarPlaybook, *, trigger_type: str, context: dict[str, object]) -> bool:
    if not pb.is_enabled:
        return False
    if pb.trigger_type != trigger_type.strip().lower():
        return False
    if pb.trigger_severities:
        sev = str(context.get("severity") or "").strip().lower()
        if sev not in pb.trigger_severities:
            return False
    if pb.trigger_categories:
        cat = str(context.get("category") or "").strip().lower()
        if cat not in pb.trigger_categories:
            return False
    return True


def _evaluate_condition(condition: dict[str, object] | None, context: dict[str, object]) -> bool:
    """Safe declarative condition evaluator (no eval/exec)."""
    if not condition:
        return True
    field = str(condition.get("field") or "").strip()
    if not field:
        return True
    actual = context.get(field)
    if "equals" in condition:
        return actual == condition["equals"]
    if "in" in condition and isinstance(condition["in"], list):
        return actual in condition["in"]
    if "gte" in condition:
        try:
            return float(actual) >= float(condition["gte"])  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return False
    return True


def execute_playbook(
    db: Session,
    *,
    pb: SoarPlaybook,
    actor_user_id: str,
    actor_email: str,
    trigger_type: str = "manual",
    trigger_entity_type: str | None = None,
    trigger_entity_id: str | None = None,
    context: dict[str, object] | None = None,
    dry_run: bool = False,
    idempotency_key: str | None = None,
    provider: BaseResponseProvider | None = None,
) -> PlaybookExecution:
    ctx = dict(context or {})
    idem = idempotency_key or f"{pb.id}:{trigger_entity_type or 'manual'}:{trigger_entity_id or secrets.token_hex(6)}:{int(dry_run)}"

    existing = db.execute(
        select(PlaybookExecution)
        .options(joinedload(PlaybookExecution.step_runs))
        .where(
            PlaybookExecution.tenant_id == pb.tenant_id,
            PlaybookExecution.idempotency_key == idem,
        )
    ).unique().scalar_one_or_none()
    if existing is not None:
        return existing

    execution = PlaybookExecution(
        execution_code=_new_execution_code(),
        tenant_id=pb.tenant_id,
        playbook_id=pb.id,
        playbook_version=pb.version,
        trigger_type=trigger_type,
        trigger_entity_type=trigger_entity_type,
        trigger_entity_id=trigger_entity_id,
        status="running",
        idempotency_key=idem,
        dry_run=dry_run,
        context=ctx,
        current_step_index=0,
        triggered_by_user_id=actor_user_id,
        triggered_by_email=actor_email,
    )
    db.add(execution)
    db.flush()

    for idx, step_def in enumerate(pb.steps or []):
        db.add(
            PlaybookExecutionStep(
                tenant_id=pb.tenant_id,
                execution_id=execution.id,
                step_index=idx,
                step_name=str(step_def.get("name") or f"Step {idx + 1}"),
                action_type=str(step_def.get("action_type") or ""),
                parameters=step_def.get("parameters") if isinstance(step_def.get("parameters"), dict) else {},  # type: ignore[arg-type]
                condition=step_def.get("condition") if isinstance(step_def.get("condition"), dict) else None,  # type: ignore[arg-type]
                status="pending",
            )
        )
    db.commit()
    return _run_execution_steps(
        db,
        pb=pb,
        execution=execution,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        provider=provider,
    )


def resume_execution_after_approval(
    db: Session,
    *,
    execution: PlaybookExecution,
    approval_request_id: str,
    actor_user_id: str,
    actor_email: str,
    provider: BaseResponseProvider | None = None,
) -> PlaybookExecution:
    pb = db.scalar(
        select(SoarPlaybook).where(
            SoarPlaybook.tenant_id == execution.tenant_id,
            SoarPlaybook.id == execution.playbook_id,
        )
    )
    if pb is None:
        execution.status = "failed"
        execution.error_message = "Playbook no longer exists"
        db.add(execution)
        db.commit()
        return execution

    execution.status = "running"
    db.add(execution)
    db.commit()
    return _run_execution_steps(
        db,
        pb=pb,
        execution=execution,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        approved_request_id=approval_request_id,
        provider=provider,
    )


def _run_execution_steps(
    db: Session,
    *,
    pb: SoarPlaybook,
    execution: PlaybookExecution,
    actor_user_id: str,
    actor_email: str,
    approved_request_id: str | None = None,
    provider: BaseResponseProvider | None = None,
) -> PlaybookExecution:
    steps = list(
        db.scalars(
            select(PlaybookExecutionStep)
            .where(PlaybookExecutionStep.execution_id == execution.id)
            .order_by(PlaybookExecutionStep.step_index.asc())
        )
    )
    ctx = dict(execution.context or {})
    started_ts = _utcnow()

    for step in steps:
        if step.status in ("completed", "skipped"):
            continue
        if step.step_index < execution.current_step_index:
            continue

        execution.current_step_index = step.step_index
        # Check timeout budget
        elapsed = (_utcnow() - started_ts).total_seconds()
        if elapsed > pb.timeout_seconds:
            step.status = "failed"
            step.error_message = f"Execution exceeded timeout ({pb.timeout_seconds}s)"
            execution.status = "failed"
            execution.error_message = step.error_message
            execution.completed_at = _utcnow()
            db.add(step)
            db.add(execution)
            db.commit()
            break

        # Evaluate declarative condition
        if not _evaluate_condition(step.condition, ctx):
            step.status = "skipped"
            step.completed_at = _utcnow()
            step.output = {"skipped": True, "reason": "condition_not_met"}
            db.add(step)
            db.commit()
            continue

        defn = ACTION_REGISTRY.get(step.action_type)
        if defn is None:
            step.status = "failed"
            step.error_message = f"Unknown action type: {step.action_type}"
            execution.status = "failed"
            execution.error_message = step.error_message
            execution.completed_at = _utcnow()
            db.add(step)
            db.add(execution)
            db.commit()
            break

        target_id = str(
            step.parameters.get("target_id")
            or ctx.get("incident_code")
            or ctx.get("alert_code")
            or ctx.get("source_ip")
            or execution.trigger_entity_id
            or ""
        )
        target_type = str(step.parameters.get("target_type") or execution.trigger_entity_type or "entity")

        # Pause for human approval on sensitive steps (unless already approved or dry_run)
        if (defn.requires_approval or pb.requires_approval) and not execution.dry_run:
            if not (approved_request_id and step.approval_request_id == approved_request_id):
                if step.status != "awaiting_approval":
                    apr = create_approval_request(
                        db,
                        tenant_id=execution.tenant_id,
                        action_type=step.action_type,
                        target_type=target_type,
                        target_id=target_id,
                        parameters=step.parameters,
                        reason=f"Playbook {pb.playbook_code} step '{step.step_name}' requires approval",
                        risk_level=defn.default_risk_level,
                        requested_by_user_id=actor_user_id,
                        requested_by_email=actor_email,
                        execution_id=execution.id,
                    )
                    step.approval_request_id = apr.id
                step.status = "awaiting_approval"
                execution.status = "awaiting_approval"
                db.add(step)
                db.add(execution)
                db.commit()
                db.refresh(execution)
                return execution

        # Execute with retry budget
        step.status = "running"
        step.started_at = _utcnow()
        max_attempts = 1 + max(0, pb.max_retries)
        last_error = ""
        final_action = None

        for attempt in range(1, max_attempts + 1):
            step.attempts = attempt
            final_action = execute_response_action(
                db,
                tenant_id=execution.tenant_id,
                action_type=step.action_type,
                target_type=target_type,
                target_id=target_id,
                parameters=step.parameters,
                actor_user_id=actor_user_id,
                actor_email=actor_email,
                dry_run=execution.dry_run,
                approval_request_id=approved_request_id if step.approval_request_id == approved_request_id else None,
                idempotency_key=f"{execution.id}:step:{step.step_index}:att:{attempt}",
                execution_id=execution.id,
                provider=provider,
            )
            if final_action.status in ("completed", "dry_run", "unavailable"):
                break
            last_error = final_action.error_message or f"status={final_action.status}"

        if final_action is not None and final_action.status in ("completed", "dry_run"):
            step.status = "completed"
            step.output = dict(final_action.result or {})
            step.completed_at = _utcnow()
            # Merge useful IDs back into execution context for subsequent steps
            if "incident_code" in step.output:
                ctx["incident_code"] = step.output["incident_code"]
            if "alert_code" in step.output:
                ctx["alert_code"] = step.output["alert_code"]
            execution.context = ctx
            db.add(step)
            db.add(execution)
            db.commit()
            # Clear approval once consumed by this step
            if step.approval_request_id == approved_request_id:
                approved_request_id = None
        else:
            step.status = "failed"
            step.error_message = (
                final_action.error_message if final_action and final_action.error_message else last_error
            )[:255]
            step.output = {"action_status": final_action.status if final_action else "failed"}
            step.completed_at = _utcnow()
            execution.status = "failed"
            execution.error_message = step.error_message
            execution.completed_at = _utcnow()
            db.add(step)
            db.add(execution)
            db.commit()
            db.refresh(execution)
            return execution

    execution.status = "completed"
    execution.current_step_index = len(steps)
    execution.completed_at = _utcnow()
    db.add(execution)
    db.commit()
    db.refresh(execution)
    return execution


def cancel_execution(db: Session, *, execution: PlaybookExecution) -> tuple[bool, str | None]:
    if execution.status not in ("pending", "running", "awaiting_approval"):
        return False, f"Cannot cancel execution in status '{execution.status}'"
    execution.status = "cancelled"
    execution.completed_at = _utcnow()
    db.add(execution)
    db.commit()
    db.refresh(execution)
    return True, None


def list_executions(
    db: Session,
    *,
    tenant_id: str,
    playbook_id: str | None = None,
    limit: int = 50,
) -> list[PlaybookExecution]:
    filters: list[Any] = [PlaybookExecution.tenant_id == tenant_id]
    if playbook_id:
        filters.append(PlaybookExecution.playbook_id == playbook_id)
    return list(
        db.scalars(
            select(PlaybookExecution)
            .options(joinedload(PlaybookExecution.step_runs), joinedload(PlaybookExecution.playbook))
            .where(*filters)
            .order_by(PlaybookExecution.started_at.desc())
            .limit(max(1, min(200, limit)))
        ).unique()
    )
