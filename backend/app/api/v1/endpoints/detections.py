"""Phase 5 detection rule management and detection engine execution endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.models import DetectionRule, DetectionRun
from app.db.session import get_db
from app.services.audit import record_audit_event
from app.services.detections import (
    VALID_RULE_TYPES,
    VALID_SEVERITIES,
    create_detection_rule,
    delete_detection_rule,
    ensure_default_detection_rules,
    get_detection_rule,
    get_rule_alert_counts,
    list_detection_rules,
    list_detection_runs,
    run_detection_engine,
    update_detection_rule,
)

router = APIRouter(prefix="/detections", tags=["detections"])


class RuleConditionsInput(BaseModel):
    event_category: str | None = Field(default=None, max_length=64)
    event_type: str | None = Field(default=None, max_length=80)
    severity_in: list[str] | None = None
    source: str | None = Field(default=None, max_length=80)
    source_type: str | None = Field(default=None, max_length=64)
    source_ip: str | None = Field(default=None, max_length=64)
    destination_ip: str | None = Field(default=None, max_length=64)
    username: str | None = Field(default=None, max_length=120)
    hostname: str | None = Field(default=None, max_length=120)
    keyword: str | None = Field(default=None, max_length=120)
    group_by: list[str] | None = None
    sequence_follow_up_category: str | None = Field(default=None, max_length=64)
    sequence_follow_up_type: str | None = Field(default=None, max_length=80)


class CreateRuleRequest(BaseModel):
    rule_code: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    name: str = Field(min_length=3, max_length=160)
    description: str = Field(default="", max_length=2000)
    category: str = Field(min_length=2, max_length=64)
    severity: str
    rule_type: str = "threshold"
    conditions: RuleConditionsInput
    threshold_count: int = Field(default=1, ge=1, le=1000)
    time_window_minutes: int = Field(default=15, ge=1, le=1440)
    remediation: str = Field(default="", max_length=2000)
    mitre_tactic: str | None = Field(default=None, max_length=80)
    mitre_technique: str | None = Field(default=None, max_length=32)
    is_enabled: bool = True

    @field_validator("severity")
    @classmethod
    def check_severity(cls, value: str) -> str:
        norm = value.strip().lower()
        if norm not in VALID_SEVERITIES:
            raise ValueError(f"severity must be one of: {', '.join(VALID_SEVERITIES)}")
        return norm

    @field_validator("rule_type")
    @classmethod
    def check_rule_type(cls, value: str) -> str:
        norm = value.strip().lower()
        if norm not in VALID_RULE_TYPES:
            raise ValueError(f"rule_type must be one of: {', '.join(VALID_RULE_TYPES)}")
        return norm


class UpdateRuleRequest(BaseModel):
    name: str | None = Field(default=None, min_length=3, max_length=160)
    description: str | None = Field(default=None, max_length=2000)
    category: str | None = Field(default=None, min_length=2, max_length=64)
    severity: str | None = None
    rule_type: str | None = None
    conditions: RuleConditionsInput | None = None
    threshold_count: int | None = Field(default=None, ge=1, le=1000)
    time_window_minutes: int | None = Field(default=None, ge=1, le=1440)
    remediation: str | None = Field(default=None, max_length=2000)
    mitre_tactic: str | None = Field(default=None, max_length=80)
    mitre_technique: str | None = Field(default=None, max_length=32)
    is_enabled: bool | None = None

    @field_validator("severity")
    @classmethod
    def check_severity(cls, value: str | None) -> str | None:
        if value is None:
            return None
        norm = value.strip().lower()
        if norm not in VALID_SEVERITIES:
            raise ValueError(f"severity must be one of: {', '.join(VALID_SEVERITIES)}")
        return norm

    @field_validator("rule_type")
    @classmethod
    def check_rule_type(cls, value: str | None) -> str | None:
        if value is None:
            return None
        norm = value.strip().lower()
        if norm not in VALID_RULE_TYPES:
            raise ValueError(f"rule_type must be one of: {', '.join(VALID_RULE_TYPES)}")
        return norm


class ToggleRuleRequest(BaseModel):
    is_enabled: bool


class RunDetectionRequest(BaseModel):
    rule_id: str | None = Field(default=None, max_length=64)
    lookback_hours: int = Field(default=24, ge=1, le=720)


class DetectionRuleResponse(BaseModel):
    id: str
    tenant_id: str
    rule_code: str
    name: str
    description: str
    category: str
    severity: str
    rule_type: str
    conditions: dict[str, Any]
    threshold_count: int
    time_window_minutes: int
    remediation: str
    mitre_tactic: str | None
    mitre_technique: str | None
    is_enabled: bool
    is_system: bool
    version: int
    alert_count: int
    created_at: str
    updated_at: str


class DetectionRunResponse(BaseModel):
    id: str
    tenant_id: str
    trigger_type: str
    rule_id: str | None
    events_evaluated: int
    rules_evaluated: int
    alerts_created: int
    alerts_deduplicated: int
    status: str
    error_message: str | None
    started_at: str
    completed_at: str | None


class SeedDefaultsResponse(BaseModel):
    created: int
    total_rules: int


def _to_rule_response(rule: DetectionRule, alert_count: int = 0) -> DetectionRuleResponse:
    return DetectionRuleResponse(
        id=rule.id,
        tenant_id=rule.tenant_id,
        rule_code=rule.rule_code,
        name=rule.name,
        description=rule.description,
        category=rule.category,
        severity=rule.severity,
        rule_type=rule.rule_type,
        conditions=rule.conditions,
        threshold_count=rule.threshold_count,
        time_window_minutes=rule.time_window_minutes,
        remediation=rule.remediation,
        mitre_tactic=rule.mitre_tactic,
        mitre_technique=rule.mitre_technique,
        is_enabled=rule.is_enabled,
        is_system=rule.is_system,
        version=rule.version,
        alert_count=alert_count,
        created_at=rule.created_at.isoformat(),
        updated_at=rule.updated_at.isoformat(),
    )


def _to_run_response(run: DetectionRun) -> DetectionRunResponse:
    return DetectionRunResponse(
        id=run.id,
        tenant_id=run.tenant_id,
        trigger_type=run.trigger_type,
        rule_id=run.rule_id,
        events_evaluated=run.events_evaluated,
        rules_evaluated=run.rules_evaluated,
        alerts_created=run.alerts_created,
        alerts_deduplicated=run.alerts_deduplicated,
        status=run.status,
        error_message=run.error_message,
        started_at=run.started_at.isoformat(),
        completed_at=run.completed_at.isoformat() if run.completed_at else None,
    )


@router.get("/rules", response_model=list[DetectionRuleResponse], summary="List tenant detection rules")
def get_rules(
    severity: str | None = Query(default=None, max_length=24),
    category: str | None = Query(default=None, max_length=64),
    is_enabled: bool | None = Query(default=None),
    search: str | None = Query(default=None, max_length=120),
    ctx: AuthContext = Depends(require_permission("rules:read")),
    db: Session = Depends(get_db),
) -> list[DetectionRuleResponse]:
    rules = list_detection_rules(
        db,
        tenant_id=ctx.tenant.id,
        severity=severity,
        category=category,
        is_enabled=is_enabled,
        search=search,
    )
    counts = get_rule_alert_counts(db, tenant_id=ctx.tenant.id)
    return [_to_rule_response(r, counts.get(r.id, 0)) for r in rules]


@router.get("/rules/{rule_id}", response_model=DetectionRuleResponse, summary="Get detection rule details")
def get_rule(
    rule_id: str,
    ctx: AuthContext = Depends(require_permission("rules:read")),
    db: Session = Depends(get_db),
) -> DetectionRuleResponse:
    rule = get_detection_rule(db, tenant_id=ctx.tenant.id, rule_id=rule_id)
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection rule not found")
    counts = get_rule_alert_counts(db, tenant_id=ctx.tenant.id)
    return _to_rule_response(rule, counts.get(rule.id, 0))


@router.post(
    "/rules",
    response_model=DetectionRuleResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a tenant detection rule",
)
def create_rule(
    payload: CreateRuleRequest,
    ctx: AuthContext = Depends(require_permission("rules:write")),
    db: Session = Depends(get_db),
) -> DetectionRuleResponse:
    try:
        rule = create_detection_rule(
            db,
            tenant_id=ctx.tenant.id,
            actor_user_id=ctx.user.id,
            rule_code=payload.rule_code,
            name=payload.name,
            description=payload.description,
            category=payload.category,
            severity=payload.severity,
            rule_type=payload.rule_type,
            conditions=payload.conditions.model_dump(exclude_none=True),
            threshold_count=payload.threshold_count,
            time_window_minutes=payload.time_window_minutes,
            remediation=payload.remediation,
            mitre_tactic=payload.mitre_tactic,
            mitre_technique=payload.mitre_technique,
            is_enabled=payload.is_enabled,
        )
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Detection rule with code '{payload.rule_code.upper()}' already exists",
        )
    record_audit_event(
        db,
        action="detection_rule.created",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="detection_rule",
        target_id=rule.rule_code,
        detail=f"Created rule '{rule.name}' ({rule.severity}/{rule.rule_type})",
    )
    return _to_rule_response(rule, 0)


@router.put("/rules/{rule_id}", response_model=DetectionRuleResponse, summary="Update a tenant detection rule")
def edit_rule(
    rule_id: str,
    payload: UpdateRuleRequest,
    ctx: AuthContext = Depends(require_permission("rules:write")),
    db: Session = Depends(get_db),
) -> DetectionRuleResponse:
    rule = get_detection_rule(db, tenant_id=ctx.tenant.id, rule_id=rule_id)
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection rule not found")
    updates = payload.model_dump(exclude_unset=True)
    if payload.conditions is not None:
        updates["conditions"] = payload.conditions.model_dump(exclude_none=True)
    updated = update_detection_rule(db, rule=rule, actor_user_id=ctx.user.id, updates=updates)
    record_audit_event(
        db,
        action="detection_rule.updated",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="detection_rule",
        target_id=updated.rule_code,
        detail=f"Updated rule '{updated.name}' to v{updated.version}",
    )
    counts = get_rule_alert_counts(db, tenant_id=ctx.tenant.id)
    return _to_rule_response(updated, counts.get(updated.id, 0))


@router.post("/rules/{rule_id}/toggle", response_model=DetectionRuleResponse, summary="Enable or disable a detection rule")
def toggle_rule(
    rule_id: str,
    payload: ToggleRuleRequest,
    ctx: AuthContext = Depends(require_permission("rules:write")),
    db: Session = Depends(get_db),
) -> DetectionRuleResponse:
    rule = get_detection_rule(db, tenant_id=ctx.tenant.id, rule_id=rule_id)
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection rule not found")
    updated = update_detection_rule(
        db,
        rule=rule,
        actor_user_id=ctx.user.id,
        updates={"is_enabled": payload.is_enabled},
    )
    state_label = "enabled" if updated.is_enabled else "disabled"
    record_audit_event(
        db,
        action=f"detection_rule.{state_label}",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="detection_rule",
        target_id=updated.rule_code,
        detail=f"Detection rule {state_label}",
    )
    counts = get_rule_alert_counts(db, tenant_id=ctx.tenant.id)
    return _to_rule_response(updated, counts.get(updated.id, 0))


@router.delete("/rules/{rule_id}", summary="Delete a tenant detection rule")
def remove_rule(
    rule_id: str,
    ctx: AuthContext = Depends(require_permission("rules:delete")),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    rule = get_detection_rule(db, tenant_id=ctx.tenant.id, rule_id=rule_id)
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection rule not found")
    code = rule.rule_code
    name = rule.name
    delete_detection_rule(db, rule=rule)
    record_audit_event(
        db,
        action="detection_rule.deleted",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="detection_rule",
        target_id=code,
        detail=f"Deleted rule '{name}'",
    )
    return {"status": "deleted", "rule_code": code}


@router.post("/seed-defaults", response_model=SeedDefaultsResponse, summary="Install built-in detection rules idempotently")
def seed_defaults(
    ctx: AuthContext = Depends(require_permission("rules:write")),
    db: Session = Depends(get_db),
) -> SeedDefaultsResponse:
    created = ensure_default_detection_rules(
        db, tenant_id=ctx.tenant.id, created_by_user_id=ctx.user.id
    )
    total = len(list_detection_rules(db, tenant_id=ctx.tenant.id))
    record_audit_event(
        db,
        action="detection_rule.defaults_seeded",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="detection_rule",
        detail=f"Ensured default detection rules (created={created}, total={total})",
    )
    return SeedDefaultsResponse(created=created, total_rules=total)


@router.post("/run", response_model=DetectionRunResponse, summary="Run detection engine against tenant events")
def trigger_detection_run(
    payload: RunDetectionRequest,
    ctx: AuthContext = Depends(require_permission("detections:run")),
    db: Session = Depends(get_db),
) -> DetectionRunResponse:
    only_rule_id: str | None = None
    trigger_type = "manual_batch"
    if payload.rule_id:
        rule = get_detection_rule(db, tenant_id=ctx.tenant.id, rule_id=payload.rule_id)
        if rule is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection rule not found")
        only_rule_id = rule.id
        trigger_type = "manual_rule"

    run = run_detection_engine(
        db,
        tenant_id=ctx.tenant.id,
        trigger_type=trigger_type,
        triggered_by_user_id=ctx.user.id,
        only_rule_id=only_rule_id,
        lookback_hours=payload.lookback_hours,
    )
    record_audit_event(
        db,
        action="detection_engine.run",
        outcome="success" if run.status == "completed" else "failure",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="detection_run",
        target_id=run.id,
        detail=f"rules={run.rules_evaluated} events={run.events_evaluated} created={run.alerts_created} dedup={run.alerts_deduplicated}",
    )
    return _to_run_response(run)


@router.get("/runs", response_model=list[DetectionRunResponse], summary="List detection engine execution history")
def get_runs(
    limit: int = Query(default=25, ge=1, le=100),
    ctx: AuthContext = Depends(require_permission("rules:read")),
    db: Session = Depends(get_db),
) -> list[DetectionRunResponse]:
    runs = list_detection_runs(db, tenant_id=ctx.tenant.id, limit=limit)
    return [_to_run_response(r) for r in runs]
