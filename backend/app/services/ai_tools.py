"""Phase 9 Secure Read-Only AI Tool Registry.

Enforces:
- Explicit allowlist of 10 read-only tools.
- Typed Pydantic input schemas.
- Server-side RBAC authorization.
- Strict tenant isolation independent of AI inputs.
- Bounded result sizes and audit logging.
- Zero raw SQL, shell execution, or dynamic code execution.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
import time
from typing import Any

from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    AIToolExecutionLog,
    DetectionRule,
    RiskScore,
    SecurityAlert,
    SecurityEntity,
    SecurityEvent,
    SecurityIncident,
    ThreatIndicator,
)
from app.services.attack_coverage import get_attack_coverage
from app.services.entities import get_entity_detail
from app.services.soc_analytics import get_soc_summary
from app.services.timeline import get_unified_timeline

MAX_TOOL_RESULTS = 25


class ToolExecutionError(RuntimeError):
    """Raised when a tool invocation is rejected or invalid."""


class ToolSpec(BaseModel):
    name: str
    required_permission: str
    description: str


# --- Input Schemas ---
class RefInput(BaseModel):
    ref: str = Field(min_length=1, max_length=120)


class SearchEventsInput(BaseModel):
    source_ip: str | None = Field(default=None, max_length=64)
    hostname: str | None = Field(default=None, max_length=120)
    username: str | None = Field(default=None, max_length=120)
    severity: str | None = Field(default=None, max_length=24)
    limit: int = Field(default=10, ge=1, le=MAX_TOOL_RESULTS)


class SearchIndicatorsInput(BaseModel):
    value: str | None = Field(default=None, max_length=256)
    indicator_type: str | None = Field(default=None, max_length=24)
    limit: int = Field(default=10, ge=1, le=MAX_TOOL_RESULTS)


class SocMetricsInput(BaseModel):
    time_range: str = Field(default="24h", max_length=16)


class EmptyInput(BaseModel):
    pass


def _iso(dt: Any) -> str | None:
    if dt is None:
        return None
    if isinstance(dt, datetime):
        return (dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).isoformat()
    return str(dt)


# --- Tool Implementations ---
def _get_alert_details(db: Session, tenant_id: str, args: RefInput) -> dict[str, object]:
    alert = db.scalar(
        select(SecurityAlert).where(
            SecurityAlert.tenant_id == tenant_id,
            or_(SecurityAlert.id == args.ref, SecurityAlert.alert_code == args.ref),
        )
    )
    if not alert:
        return {"found": False, "items": []}
    return {
        "found": True,
        "count": 1,
        "alert": {
            "id": alert.id,
            "alert_code": alert.alert_code,
            "title": alert.title,
            "severity": alert.severity,
            "status": alert.status,
            "category": alert.category,
            "rule_code": alert.rule_code,
            "source_ip": alert.source_ip,
            "hostname": alert.hostname,
            "username": alert.username,
            "mitre_technique": alert.mitre_technique,
            "event_count": alert.event_count,
            "detected_at": _iso(alert.detected_at),
        },
    }


def _get_incident_details(db: Session, tenant_id: str, args: RefInput) -> dict[str, object]:
    inc = db.scalar(
        select(SecurityIncident).where(
            SecurityIncident.tenant_id == tenant_id,
            or_(SecurityIncident.id == args.ref, SecurityIncident.incident_code == args.ref),
        )
    )
    if not inc:
        return {"found": False, "items": []}
    return {
        "found": True,
        "count": 1,
        "incident": {
            "id": inc.id,
            "incident_code": inc.incident_code,
            "title": inc.title,
            "severity": inc.severity,
            "priority": inc.priority,
            "status": inc.status,
            "category": inc.category,
            "assigned_to_email": inc.assigned_to_email,
            "created_at": _iso(inc.created_at),
        },
    }


def _search_security_events(db: Session, tenant_id: str, args: SearchEventsInput) -> dict[str, object]:
    preds = [SecurityEvent.tenant_id == tenant_id]
    if args.source_ip:
        preds.append(SecurityEvent.source_ip == args.source_ip)
    if args.hostname:
        preds.append(SecurityEvent.hostname == args.hostname)
    if args.username:
        preds.append(SecurityEvent.username == args.username)
    if args.severity:
        preds.append(SecurityEvent.severity == args.severity)
    rows = list(
        db.scalars(
            select(SecurityEvent)
            .where(*preds)
            .order_by(SecurityEvent.event_timestamp.desc())
            .limit(min(args.limit, MAX_TOOL_RESULTS))
        )
    )
    return {
        "count": len(rows),
        "items": [
            {
                "event_id": e.event_id,
                "severity": e.severity,
                "event_category": e.event_category,
                "event_type": e.event_type,
                "source_ip": e.source_ip,
                "hostname": e.hostname,
                "username": e.username,
                "event_timestamp": _iso(e.event_timestamp),
            }
            for e in rows
        ],
    }


def _search_threat_indicators(db: Session, tenant_id: str, args: SearchIndicatorsInput) -> dict[str, object]:
    preds = [ThreatIndicator.tenant_id == tenant_id]
    if args.value:
        preds.append(ThreatIndicator.value == args.value)
    if args.indicator_type:
        preds.append(ThreatIndicator.indicator_type == args.indicator_type)
    rows = list(
        db.scalars(
            select(ThreatIndicator)
            .where(*preds)
            .order_by(ThreatIndicator.last_seen_at.desc())
            .limit(min(args.limit, MAX_TOOL_RESULTS))
        )
    )
    return {
        "count": len(rows),
        "items": [
            {
                "id": i.id,
                "indicator_type": i.indicator_type,
                "value": i.value,
                "severity": i.severity,
                "confidence": i.confidence,
                "source": i.source,
                "is_active": i.is_active,
            }
            for i in rows
        ],
    }


def _get_entity_relationships(db: Session, tenant_id: str, args: RefInput) -> dict[str, object]:
    ent = db.scalar(
        select(SecurityEntity).where(
            SecurityEntity.tenant_id == tenant_id,
            or_(SecurityEntity.id == args.ref, SecurityEntity.value == args.ref),
        )
    )
    if not ent:
        return {"found": False, "count": 0, "relationships": []}
    detail = get_entity_detail(db, tenant_id=tenant_id, entity_id=ent.id)
    if not detail:
        return {"found": False, "count": 0, "relationships": []}
    rels = detail.get("relationships", [])
    return {
        "found": True,
        "count": len(rels) if isinstance(rels, list) else 0,
        "entity": detail.get("entity"),
        "relationships": rels[:MAX_TOOL_RESULTS] if isinstance(rels, list) else [],
    }


def _get_risk_score(db: Session, tenant_id: str, args: RefInput) -> dict[str, object]:
    alert = db.scalar(
        select(SecurityAlert).where(
            SecurityAlert.tenant_id == tenant_id,
            or_(SecurityAlert.id == args.ref, SecurityAlert.alert_code == args.ref),
        )
    )
    if not alert:
        return {"found": False, "count": 0}
    rs = db.scalar(
        select(RiskScore).where(RiskScore.tenant_id == tenant_id, RiskScore.alert_id == alert.id)
    )
    if not rs:
        return {"found": False, "count": 0}
    return {
        "found": True,
        "count": 1,
        "alert_code": alert.alert_code,
        "score": rs.score,
        "risk_level": rs.risk_level,
        "ti_match_count": rs.ti_match_count,
        "factors": rs.factors,
    }


def _get_detection_rule_details(db: Session, tenant_id: str, args: RefInput) -> dict[str, object]:
    rule = db.scalar(
        select(DetectionRule).where(
            DetectionRule.tenant_id == tenant_id,
            or_(DetectionRule.id == args.ref, DetectionRule.rule_code == args.ref),
        )
    )
    if not rule:
        return {"found": False, "count": 0}
    return {
        "found": True,
        "count": 1,
        "rule": {
            "id": rule.id,
            "rule_code": rule.rule_code,
            "name": rule.name,
            "category": rule.category,
            "severity": rule.severity,
            "mitre_technique": rule.mitre_technique,
            "is_enabled": rule.is_enabled,
        },
    }


def _get_incident_timeline(db: Session, tenant_id: str, args: RefInput) -> dict[str, object]:
    tl = get_unified_timeline(db, tenant_id=tenant_id, incident_id=args.ref, page=1, page_size=MAX_TOOL_RESULTS)
    items = tl.get("items", [])
    return {"count": len(items) if isinstance(items, list) else 0, "items": items}


def _get_attack_coverage(db: Session, tenant_id: str, _args: EmptyInput) -> dict[str, object]:
    cov = get_attack_coverage(db, tenant_id=tenant_id)
    return {"count": 1, "summary": cov.get("summary"), "catalog_version": cov.get("catalog_version")}


def _get_soc_metrics(db: Session, tenant_id: str, args: SocMetricsInput) -> dict[str, object]:
    summary = get_soc_summary(db, tenant_id=tenant_id, time_range=args.time_range)
    return {"count": 1, "time_range": summary["time_range"], "kpis": summary["kpis"]}


# Explicit Allowlist Registry
_REGISTRY: dict[str, tuple[str, type[BaseModel], str, Callable[[Session, str, Any], dict[str, object]]]] = {
    "get_alert_details": ("alerts:read", RefInput, "Fetch tenant-scoped alert details by ID or alert_code.", _get_alert_details),
    "get_incident_details": ("incidents:read", RefInput, "Fetch tenant-scoped incident details by ID or incident_code.", _get_incident_details),
    "search_security_events": ("events:read", SearchEventsInput, "Search normalized security events by IP, host, user, or severity.", _search_security_events),
    "search_threat_indicators": ("intelligence:read", SearchIndicatorsInput, "Search threat intelligence indicators.", _search_threat_indicators),
    "get_entity_relationships": ("entities:read", RefInput, "Get observed relationships for an entity.", _get_entity_relationships),
    "get_risk_score": ("risk:read", RefInput, "Get deterministic risk score and factors for an alert.", _get_risk_score),
    "get_detection_rule_details": ("rules:read", RefInput, "Fetch detection rule configuration by ID or rule_code.", _get_detection_rule_details),
    "get_incident_timeline": ("soc:read", RefInput, "Retrieve chronological timeline for an incident.", _get_incident_timeline),
    "get_attack_coverage": ("attack_coverage:read", EmptyInput, "Retrieve MITRE ATT&CK subset coverage summary.", _get_attack_coverage),
    "get_soc_metrics": ("soc:read", SocMetricsInput, "Retrieve SOC Command Center KPIs for a time range.", _get_soc_metrics),
}


def list_registered_tools() -> list[ToolSpec]:
    return [
        ToolSpec(name=name, required_permission=perm, description=desc)
        for name, (perm, _schema, desc, _fn) in sorted(_REGISTRY.items())
    ]


def execute_tool(
    db: Session,
    *,
    tenant_id: str,
    user_id: str,
    permissions: frozenset[str],
    tool_name: str,
    raw_args: dict[str, object],
) -> dict[str, object]:
    """Execute an allowlisted read-only tool with strict RBAC, tenant isolation, and audit logging."""
    t0 = time.perf_counter()
    entry = _REGISTRY.get(tool_name)
    if entry is None:
        db.add(
            AIToolExecutionLog(
                tenant_id=tenant_id,
                user_id=user_id,
                tool_name=tool_name[:64],
                outcome="denied",
                duration_ms=0,
                result_count=0,
                error_message="Unknown or disallowed tool",
                executed_at=datetime.now(timezone.utc),
            )
        )
        db.commit()
        raise ToolExecutionError(f"Tool '{tool_name}' is not in the allowlist.")

    required_perm, schema_cls, _desc, handler = entry
    if required_perm not in permissions:
        db.add(
            AIToolExecutionLog(
                tenant_id=tenant_id,
                user_id=user_id,
                tool_name=tool_name,
                outcome="denied",
                duration_ms=0,
                result_count=0,
                error_message=f"Missing required permission: {required_perm}",
                executed_at=datetime.now(timezone.utc),
            )
        )
        db.commit()
        raise ToolExecutionError(f"Insufficient permissions for tool '{tool_name}'.")

    try:
        parsed_args = schema_cls.model_validate(raw_args or {})
        result = handler(db, tenant_id, parsed_args)
        duration_ms = int((time.perf_counter() - t0) * 1000)
        count = int(result.get("count", 0)) if isinstance(result, dict) else 0
        db.add(
            AIToolExecutionLog(
                tenant_id=tenant_id,
                user_id=user_id,
                tool_name=tool_name,
                outcome="success",
                duration_ms=duration_ms,
                result_count=count,
                error_message="",
                executed_at=datetime.now(timezone.utc),
            )
        )
        db.commit()
        return result
    except ValidationError as exc:
        db.add(
            AIToolExecutionLog(
                tenant_id=tenant_id,
                user_id=user_id,
                tool_name=tool_name,
                outcome="error",
                duration_ms=int((time.perf_counter() - t0) * 1000),
                result_count=0,
                error_message="Input validation failed",
                executed_at=datetime.now(timezone.utc),
            )
        )
        db.commit()
        raise ToolExecutionError(f"Invalid arguments for tool '{tool_name}': {exc}") from exc
