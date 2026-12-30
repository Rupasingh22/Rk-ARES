"""Phase 5 deterministic rule-based detection engine and rule management service."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
import logging
from typing import Any
import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import (
    AlertEvent,
    AlertHistory,
    DetectionRule,
    DetectionRun,
    SecurityAlert,
    SecurityEvent,
)

logger = logging.getLogger(__name__)

VALID_SEVERITIES = ("critical", "high", "medium", "low", "informational")
VALID_RULE_TYPES = ("single_event", "threshold", "sequence")
ACTIVE_ALERT_STATUSES = ("new", "acknowledged", "investigating")
ALLOWED_GROUP_BY_FIELDS = ("source_ip", "username", "hostname", "source", "asset_reference")

DEFAULT_DETECTION_RULES: tuple[dict[str, Any], ...] = (
    {
        "rule_code": "RULE-AUTH-001",
        "name": "Repeated Failed Login Attempts",
        "description": "Detects multiple failed authentication attempts from the same source IP and user within a short time window.",
        "category": "failed_login",
        "severity": "high",
        "rule_type": "threshold",
        "conditions": {
            "event_category": "failed_login",
            "group_by": ["source_ip", "username"],
        },
        "threshold_count": 3,
        "time_window_minutes": 15,
        "remediation": "Verify whether the attempts originate from a legitimate user or automated brute-force source. Consider temporary IP blocking and password reset review.",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110",
    },
    {
        "rule_code": "RULE-AUTH-002",
        "name": "Brute-Force Followed by Successful Login",
        "description": "Detects repeated failed login attempts for a user followed by a successful login within the correlation window.",
        "category": "authentication",
        "severity": "critical",
        "rule_type": "sequence",
        "conditions": {
            "event_category": "failed_login",
            "sequence_follow_up_category": "successful_login",
            "group_by": ["username"],
        },
        "threshold_count": 3,
        "time_window_minutes": 30,
        "remediation": "Treat as potential account compromise. Revoke active sessions, enforce MFA verification, and inspect post-login activity.",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110.001",
    },
    {
        "rule_code": "RULE-IAM-001",
        "name": "Privileged Role or Access Change",
        "description": "Alerts on privilege escalation or administrative role grant events.",
        "category": "privilege_change",
        "severity": "high",
        "rule_type": "single_event",
        "conditions": {
            "event_category": "privilege_change",
            "group_by": ["username", "hostname"],
        },
        "threshold_count": 1,
        "time_window_minutes": 15,
        "remediation": "Confirm the change matches an approved change ticket and verify least-privilege assignment.",
        "mitre_tactic": "Privilege Escalation",
        "mitre_technique": "T1078",
    },
    {
        "rule_code": "RULE-POL-001",
        "name": "Security Policy Modification",
        "description": "Detects changes to security policies, storage ACLs, or control configurations.",
        "category": "security_policy",
        "severity": "high",
        "rule_type": "single_event",
        "conditions": {
            "event_category": "security_policy",
            "group_by": ["hostname", "username"],
        },
        "threshold_count": 1,
        "time_window_minutes": 15,
        "remediation": "Review policy diff, validate authorization, and roll back unauthorized exposure immediately.",
        "mitre_tactic": "Defense Evasion",
        "mitre_technique": "T1562",
    },
    {
        "rule_code": "RULE-EP-001",
        "name": "Suspicious Unsigned Process Execution",
        "description": "Detects execution of unsigned scripts or suspicious processes reported by endpoint telemetry.",
        "category": "suspicious_process",
        "severity": "critical",
        "rule_type": "single_event",
        "conditions": {
            "event_category": "suspicious_process",
            "group_by": ["hostname", "username"],
        },
        "threshold_count": 1,
        "time_window_minutes": 15,
        "remediation": "Isolate the endpoint if suspicious activity is confirmed, inspect process lineage, and collect volatile artifacts.",
        "mitre_tactic": "Execution",
        "mitre_technique": "T1059",
    },
    {
        "rule_code": "RULE-NET-001",
        "name": "Repeated Denied Firewall Egress",
        "description": "Detects multiple blocked outbound firewall events from the same source IP, indicating potential scanning or C2 beacons.",
        "category": "firewall",
        "severity": "high",
        "rule_type": "threshold",
        "conditions": {
            "event_category": "firewall",
            "group_by": ["source_ip"],
        },
        "threshold_count": 2,
        "time_window_minutes": 20,
        "remediation": "Inspect destination IPs/ports and correlate with endpoint processes initiating outbound traffic.",
        "mitre_tactic": "Exfiltration",
        "mitre_technique": "T1041",
    },
    {
        "rule_code": "RULE-DNS-001",
        "name": "Abnormal DNS NXDOMAIN Burst",
        "description": "Detects repeated DNS NXDOMAIN bursts from a single IP, potentially indicating DGA or misconfigured software.",
        "category": "dns",
        "severity": "medium",
        "rule_type": "threshold",
        "conditions": {
            "event_category": "dns",
            "group_by": ["source_ip"],
        },
        "threshold_count": 3,
        "time_window_minutes": 15,
        "remediation": "Review queried domains and host DNS logs to distinguish DGA activity from broken client configuration.",
        "mitre_tactic": "Command and Control",
        "mitre_technique": "T1071.004",
    },
    {
        "rule_code": "RULE-AUTH-003",
        "name": "Multiple MFA Challenges from Same IP",
        "description": "Detects repeated MFA challenge events from a single source IP which may indicate MFA fatigue testing.",
        "category": "authentication",
        "severity": "medium",
        "rule_type": "threshold",
        "conditions": {
            "event_category": "authentication",
            "group_by": ["source_ip"],
        },
        "threshold_count": 3,
        "time_window_minutes": 15,
        "remediation": "Contact the user to confirm legitimate sign-in attempts and consider revoking suspicious tokens.",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1621",
    },
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def ensure_default_detection_rules(
    db: Session,
    *,
    tenant_id: str,
    created_by_user_id: str | None = None,
) -> int:
    """Idempotently ensure built-in detection rules exist for a tenant."""
    existing_codes = set(
        db.scalars(
            select(DetectionRule.rule_code).where(DetectionRule.tenant_id == tenant_id)
        )
    )
    created = 0
    for rdef in DEFAULT_DETECTION_RULES:
        if rdef["rule_code"] in existing_codes:
            continue
        db.add(
            DetectionRule(
                tenant_id=tenant_id,
                rule_code=rdef["rule_code"],
                name=rdef["name"],
                description=rdef["description"],
                category=rdef["category"],
                severity=rdef["severity"],
                rule_type=rdef["rule_type"],
                conditions=rdef["conditions"],
                threshold_count=rdef["threshold_count"],
                time_window_minutes=rdef["time_window_minutes"],
                remediation=rdef["remediation"],
                mitre_tactic=rdef.get("mitre_tactic"),
                mitre_technique=rdef.get("mitre_technique"),
                is_enabled=True,
                is_system=True,
                version=1,
                created_by_user_id=created_by_user_id,
                updated_by_user_id=created_by_user_id,
            )
        )
        created += 1
    if created > 0:
        db.commit()
    return created


def list_detection_rules(
    db: Session,
    *,
    tenant_id: str,
    severity: str | None = None,
    category: str | None = None,
    is_enabled: bool | None = None,
    search: str | None = None,
) -> list[DetectionRule]:
    filters: list[Any] = [DetectionRule.tenant_id == tenant_id]
    if severity and severity != "all":
        filters.append(DetectionRule.severity == severity.strip().lower())
    if category and category != "all":
        filters.append(DetectionRule.category == category.strip().lower())
    if is_enabled is not None:
        filters.append(DetectionRule.is_enabled == is_enabled)
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        filters.append(
            DetectionRule.rule_code.ilike(pattern)
            | DetectionRule.name.ilike(pattern)
            | DetectionRule.description.ilike(pattern)
            | DetectionRule.category.ilike(pattern)
        )

    return list(
        db.scalars(
            select(DetectionRule)
            .where(*filters)
            .order_by(DetectionRule.is_enabled.desc(), DetectionRule.rule_code.asc())
        )
    )


def get_detection_rule(
    db: Session,
    *,
    tenant_id: str,
    rule_id: str,
) -> DetectionRule | None:
    return db.scalar(
        select(DetectionRule).where(
            DetectionRule.tenant_id == tenant_id,
            (DetectionRule.id == rule_id) | (DetectionRule.rule_code == rule_id),
        )
    )


def get_rule_alert_counts(db: Session, *, tenant_id: str) -> dict[str, int]:
    rows = db.execute(
        select(SecurityAlert.rule_id, func.count(SecurityAlert.id))
        .where(SecurityAlert.tenant_id == tenant_id, SecurityAlert.rule_id.is_not(None))
        .group_by(SecurityAlert.rule_id)
    ).all()
    return {str(row[0]): int(row[1]) for row in rows if row[0]}


def _sanitize_conditions(raw: dict[str, Any]) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    for key in (
        "event_category",
        "event_type",
        "source",
        "source_type",
        "source_ip",
        "destination_ip",
        "username",
        "hostname",
        "keyword",
        "sequence_follow_up_category",
        "sequence_follow_up_type",
    ):
        val = raw.get(key)
        if isinstance(val, str) and val.strip():
            lower_keys = (
                "event_category",
                "event_type",
                "source_type",
                "sequence_follow_up_category",
                "sequence_follow_up_type",
            )
            clean[key] = val.strip().lower() if key in lower_keys else val.strip()

    sev_in = raw.get("severity_in")
    if isinstance(sev_in, list):
        filtered = [str(s).strip().lower() for s in sev_in if str(s).strip().lower() in VALID_SEVERITIES]
        if filtered:
            clean["severity_in"] = filtered

    group_by = raw.get("group_by")
    if isinstance(group_by, list):
        valid_groups = [str(g).strip().lower() for g in group_by if str(g).strip().lower() in ALLOWED_GROUP_BY_FIELDS]
        if valid_groups:
            clean["group_by"] = valid_groups
    return clean


def create_detection_rule(
    db: Session,
    *,
    tenant_id: str,
    actor_user_id: str,
    rule_code: str,
    name: str,
    description: str,
    category: str,
    severity: str,
    rule_type: str,
    conditions: dict[str, Any],
    threshold_count: int,
    time_window_minutes: int,
    remediation: str,
    mitre_tactic: str | None = None,
    mitre_technique: str | None = None,
    is_enabled: bool = True,
) -> DetectionRule:
    rule = DetectionRule(
        tenant_id=tenant_id,
        rule_code=rule_code.strip().upper(),
        name=name.strip(),
        description=description.strip(),
        category=category.strip().lower(),
        severity=severity.strip().lower(),
        rule_type=rule_type.strip().lower(),
        conditions=_sanitize_conditions(conditions),
        threshold_count=max(1, threshold_count),
        time_window_minutes=max(1, min(1440, time_window_minutes)),
        remediation=remediation.strip(),
        mitre_tactic=mitre_tactic.strip() if mitre_tactic else None,
        mitre_technique=mitre_technique.strip().upper() if mitre_technique else None,
        is_enabled=is_enabled,
        is_system=False,
        version=1,
        created_by_user_id=actor_user_id,
        updated_by_user_id=actor_user_id,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return rule


def update_detection_rule(
    db: Session,
    *,
    rule: DetectionRule,
    actor_user_id: str,
    updates: dict[str, Any],
) -> DetectionRule:
    for field in (
        "name",
        "description",
        "category",
        "severity",
        "rule_type",
        "threshold_count",
        "time_window_minutes",
        "remediation",
        "mitre_tactic",
        "mitre_technique",
        "is_enabled",
    ):
        if field in updates and updates[field] is not None:
            val = updates[field]
            if field in ("category", "severity", "rule_type") and isinstance(val, str):
                val = val.strip().lower()
            elif field == "mitre_technique" and isinstance(val, str):
                val = val.strip().upper() or None
            elif field in ("name", "description", "remediation", "mitre_tactic") and isinstance(val, str):
                val = val.strip()
            setattr(rule, field, val)
    if "conditions" in updates and updates["conditions"] is not None:
        rule.conditions = _sanitize_conditions(updates["conditions"])
    rule.version += 1
    rule.updated_by_user_id = actor_user_id
    rule.updated_at = _utcnow()
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return rule


def delete_detection_rule(db: Session, *, rule: DetectionRule) -> None:
    db.delete(rule)
    db.commit()


def event_matches_conditions(
    event: SecurityEvent,
    conditions: dict[str, Any],
    *,
    category_override: str | None = None,
    type_override: str | None = None,
) -> bool:
    expected_cat = category_override or conditions.get("event_category")
    if expected_cat and event.event_category.lower() != str(expected_cat).lower():
        return False

    expected_type = type_override or conditions.get("event_type")
    if expected_type and event.event_type.lower() != str(expected_type).lower():
        return False

    sev_in = conditions.get("severity_in")
    if isinstance(sev_in, list) and sev_in:
        if event.severity.lower() not in {str(s).lower() for s in sev_in}:
            return False

    if conditions.get("source") and event.source.lower() != str(conditions["source"]).lower():
        return False
    if conditions.get("source_type") and event.source_type.lower() != str(conditions["source_type"]).lower():
        return False
    if conditions.get("source_ip") and (event.source_ip or "") != str(conditions["source_ip"]):
        return False
    if conditions.get("destination_ip") and (event.destination_ip or "") != str(conditions["destination_ip"]):
        return False
    if conditions.get("username") and (event.username or "").lower() != str(conditions["username"]).lower():
        return False
    if conditions.get("hostname") and (event.hostname or "").lower() != str(conditions["hostname"]).lower():
        return False

    keyword = conditions.get("keyword")
    if isinstance(keyword, str) and keyword.strip():
        needle = keyword.strip().lower()
        haystack = " ".join(
            [
                event.event_type or "",
                event.source or "",
                event.hostname or "",
                event.username or "",
                str(event.raw_payload),
            ]
        ).lower()
        if needle not in haystack:
            return False
    return True


def _build_group_key(event: SecurityEvent, group_by: list[str]) -> str:
    if not group_by:
        return event.event_id
    parts = [f"{field}={getattr(event, field, None) or 'unknown'}" for field in group_by]
    return "|".join(parts)


def _compute_alert_dedup_key(*, tenant_id: str, rule_id: str, group_key: str) -> str:
    raw = f"{tenant_id}|{rule_id}|{group_key}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _upsert_alert_from_match(
    db: Session,
    *,
    tenant_id: str,
    rule: DetectionRule,
    group_key: str,
    matched_events: list[SecurityEvent],
) -> tuple[bool, bool]:
    dedup_key = _compute_alert_dedup_key(tenant_id=tenant_id, rule_id=rule.id, group_key=group_key)
    sorted_events = sorted(matched_events, key=lambda e: _as_utc(e.event_timestamp))
    first_seen = _as_utc(sorted_events[0].event_timestamp)
    last_seen = _as_utc(sorted_events[-1].event_timestamp)
    sample = sorted_events[-1]
    window_cutoff = last_seen - timedelta(minutes=max(1, rule.time_window_minutes))

    existing = db.scalar(
        select(SecurityAlert)
        .where(
            SecurityAlert.tenant_id == tenant_id,
            SecurityAlert.dedup_key == dedup_key,
            SecurityAlert.status.in_(ACTIVE_ALERT_STATUSES),
            SecurityAlert.last_seen_at >= window_cutoff,
        )
        .order_by(SecurityAlert.detected_at.desc())
    )

    if existing is not None:
        existing_event_ids = set(
            db.scalars(
                select(AlertEvent.security_event_id).where(AlertEvent.alert_id == existing.id)
            )
        )
        added_count = 0
        for evt in sorted_events:
            if evt.id not in existing_event_ids:
                db.add(
                    AlertEvent(
                        tenant_id=tenant_id,
                        alert_id=existing.id,
                        security_event_id=evt.id,
                    )
                )
                added_count += 1
        if added_count > 0:
            existing.event_count = len(existing_event_ids) + added_count
            if last_seen > _as_utc(existing.last_seen_at):
                existing.last_seen_at = last_seen
            existing.updated_at = _utcnow()
            db.add(existing)
            db.add(
                AlertHistory(
                    tenant_id=tenant_id,
                    alert_id=existing.id,
                    action="deduplicated",
                    detail=f"Correlated {added_count} additional matching event(s) into active alert",
                )
            )
        return False, True

    context_parts = []
    if sample.username:
        context_parts.append(sample.username)
    if sample.source_ip:
        context_parts.append(sample.source_ip)
    elif sample.hostname:
        context_parts.append(sample.hostname)
    context_suffix = f" ({', '.join(context_parts)})" if context_parts else ""
    title = f"{rule.name}{context_suffix}"[:200]

    alert = SecurityAlert(
        alert_code=f"ALT-{uuid.uuid4().hex[:8].upper()}",
        tenant_id=tenant_id,
        rule_id=rule.id,
        rule_code=rule.rule_code,
        rule_name=rule.name,
        title=title,
        description=rule.description,
        severity=rule.severity,
        status="new",
        category=rule.category,
        source=sample.source,
        source_ip=sample.source_ip,
        hostname=sample.hostname,
        username=sample.username,
        asset_reference=sample.asset_reference,
        mitre_technique=rule.mitre_technique,
        remediation=rule.remediation,
        event_count=len(sorted_events),
        dedup_key=dedup_key,
        is_synthetic=all(evt.is_synthetic for evt in sorted_events),
        first_seen_at=first_seen,
        last_seen_at=last_seen,
        detected_at=_utcnow(),
    )
    db.add(alert)
    db.flush()

    for evt in sorted_events:
        db.add(
            AlertEvent(
                tenant_id=tenant_id,
                alert_id=alert.id,
                security_event_id=evt.id,
            )
        )
    db.add(
        AlertHistory(
            tenant_id=tenant_id,
            alert_id=alert.id,
            action="created",
            to_value="new",
            detail=f"Triggered by rule {rule.rule_code} v{rule.version} ({len(sorted_events)} event(s))",
        )
    )
    return True, False


def _evaluate_rule_on_events(
    db: Session,
    *,
    tenant_id: str,
    rule: DetectionRule,
    events: list[SecurityEvent],
) -> tuple[int, int]:
    conditions = rule.conditions if isinstance(rule.conditions, dict) else {}
    group_by = conditions.get("group_by") if isinstance(conditions.get("group_by"), list) else []
    threshold = max(1, rule.threshold_count)
    window = timedelta(minutes=max(1, rule.time_window_minutes))

    created = 0
    deduplicated = 0

    if rule.rule_type == "single_event":
        for evt in events:
            if event_matches_conditions(evt, conditions):
                gkey = _build_group_key(evt, group_by)
                c, d = _upsert_alert_from_match(
                    db, tenant_id=tenant_id, rule=rule, group_key=gkey, matched_events=[evt]
                )
                created += int(c)
                deduplicated += int(d)
        return created, deduplicated

    if rule.rule_type == "sequence":
        follow_cat = conditions.get("sequence_follow_up_category")
        follow_type = conditions.get("sequence_follow_up_type")
        if not follow_cat and not follow_type:
            return 0, 0
        seq_group_by = group_by or ["username"]
        primary_groups: dict[str, list[SecurityEvent]] = defaultdict(list)
        followup_groups: dict[str, list[SecurityEvent]] = defaultdict(list)
        for evt in events:
            if event_matches_conditions(evt, conditions):
                primary_groups[_build_group_key(evt, seq_group_by)].append(evt)
            elif event_matches_conditions(
                evt,
                {},
                category_override=str(follow_cat) if follow_cat else None,
                type_override=str(follow_type) if follow_type else None,
            ):
                followup_groups[_build_group_key(evt, seq_group_by)].append(evt)

        for gkey, f_events in followup_groups.items():
            p_events = primary_groups.get(gkey, [])
            if not p_events:
                continue
            for f_evt in sorted(f_events, key=lambda e: _as_utc(e.event_timestamp)):
                f_ts = _as_utc(f_evt.event_timestamp)
                preceding = [
                    p for p in p_events
                    if (f_ts - window) <= _as_utc(p.event_timestamp) <= f_ts
                ]
                if len(preceding) >= threshold:
                    c, d = _upsert_alert_from_match(
                        db,
                        tenant_id=tenant_id,
                        rule=rule,
                        group_key=gkey,
                        matched_events=[*preceding, f_evt],
                    )
                    created += int(c)
                    deduplicated += int(d)
        return created, deduplicated

    groups: dict[str, list[SecurityEvent]] = defaultdict(list)
    for evt in events:
        if event_matches_conditions(evt, conditions):
            groups[_build_group_key(evt, group_by)].append(evt)

    for gkey, g_events in groups.items():
        ordered = sorted(g_events, key=lambda e: _as_utc(e.event_timestamp))
        if len(ordered) < threshold:
            continue
        latest_ts = _as_utc(ordered[-1].event_timestamp)
        in_window = [e for e in ordered if (latest_ts - window) <= _as_utc(e.event_timestamp)]
        if len(in_window) >= threshold:
            c, d = _upsert_alert_from_match(
                db, tenant_id=tenant_id, rule=rule, group_key=gkey, matched_events=in_window
            )
            created += int(c)
            deduplicated += int(d)

    return created, deduplicated


def run_detection_engine(
    db: Session,
    *,
    tenant_id: str,
    trigger_type: str = "manual_batch",
    triggered_by_user_id: str | None = None,
    only_rule_id: str | None = None,
    lookback_hours: int = 24,
) -> DetectionRun:
    run = DetectionRun(
        tenant_id=tenant_id,
        trigger_type=trigger_type,
        rule_id=only_rule_id,
        status="running",
        triggered_by_user_id=triggered_by_user_id,
        started_at=_utcnow(),
    )
    db.add(run)
    db.flush()

    try:
        rule_query = select(DetectionRule).where(
            DetectionRule.tenant_id == tenant_id,
            DetectionRule.is_enabled.is_(True),
        )
        if only_rule_id:
            rule_query = select(DetectionRule).where(
                DetectionRule.tenant_id == tenant_id,
                DetectionRule.id == only_rule_id,
            )
        rules = list(db.scalars(rule_query))

        cutoff = _utcnow() - timedelta(hours=max(1, min(720, lookback_hours)))
        events = list(
            db.scalars(
                select(SecurityEvent)
                .where(
                    SecurityEvent.tenant_id == tenant_id,
                    SecurityEvent.event_timestamp >= cutoff,
                )
                .order_by(SecurityEvent.event_timestamp.asc())
            )
        )

        total_created = 0
        total_dedup = 0
        for rule in rules:
            c, d = _evaluate_rule_on_events(db, tenant_id=tenant_id, rule=rule, events=events)
            total_created += c
            total_dedup += d

        run.events_evaluated = len(events)
        run.rules_evaluated = len(rules)
        run.alerts_created = total_created
        run.alerts_deduplicated = total_dedup
        run.status = "completed"
        run.completed_at = _utcnow()
        db.add(run)
        db.commit()
        db.refresh(run)
        logger.info(
            "Detection run %s completed (tenant=%s, trigger=%s, rules=%d, events=%d, created=%d, dedup=%d)",
            run.id,
            tenant_id,
            trigger_type,
            run.rules_evaluated,
            run.events_evaluated,
            run.alerts_created,
            run.alerts_deduplicated,
        )
        return run
    except Exception as exc:
        logger.exception("Detection run %s failed for tenant %s", run.id, tenant_id, exc_info=exc)
        db.rollback()
        failed_run = DetectionRun(
            tenant_id=tenant_id,
            trigger_type=trigger_type,
            rule_id=only_rule_id,
            status="failed",
            error_message=str(exc)[:255],
            triggered_by_user_id=triggered_by_user_id,
            started_at=run.started_at,
            completed_at=_utcnow(),
        )
        db.add(failed_run)
        db.commit()
        db.refresh(failed_run)
        return failed_run


def list_detection_runs(
    db: Session,
    *,
    tenant_id: str,
    limit: int = 25,
) -> list[DetectionRun]:
    return list(
        db.scalars(
            select(DetectionRun)
            .where(DetectionRun.tenant_id == tenant_id)
            .order_by(DetectionRun.started_at.desc())
            .limit(max(1, min(100, limit)))
        )
    )
