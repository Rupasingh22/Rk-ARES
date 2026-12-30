"""Synthetic security event validation, normalization, deduplication, and storage."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import random
from typing import Any
import uuid

from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.correlation import get_correlation_id
from app.db.models import SecurityEvent

SUPPORTED_CATEGORIES: tuple[str, ...] = (
    "authentication",
    "failed_login",
    "successful_login",
    "network_connection",
    "firewall",
    "endpoint_activity",
    "dns",
    "suspicious_process",
    "privilege_change",
    "security_policy",
)

SEVERITY_ALIASES: dict[str, str] = {
    "crit": "critical",
    "critical": "critical",
    "sev1": "critical",
    "p1": "critical",
    "high": "high",
    "error": "high",
    "sev2": "high",
    "p2": "high",
    "med": "medium",
    "medium": "medium",
    "warn": "medium",
    "warning": "medium",
    "sev3": "medium",
    "p3": "medium",
    "low": "low",
    "notice": "low",
    "sev4": "low",
    "p4": "low",
    "info": "informational",
    "informational": "informational",
    "debug": "informational",
    "sev5": "informational",
}

CATEGORY_ALIASES: dict[str, str] = {
    "auth": "authentication",
    "authentication": "authentication",
    "login_failed": "failed_login",
    "failed_login": "failed_login",
    "auth_failure": "failed_login",
    "login_success": "successful_login",
    "successful_login": "successful_login",
    "auth_success": "successful_login",
    "network": "network_connection",
    "network_connection": "network_connection",
    "netflow": "network_connection",
    "firewall": "firewall",
    "fw": "firewall",
    "endpoint": "endpoint_activity",
    "endpoint_activity": "endpoint_activity",
    "edr": "endpoint_activity",
    "dns": "dns",
    "process": "suspicious_process",
    "suspicious_process": "suspicious_process",
    "privilege": "privilege_change",
    "privilege_change": "privilege_change",
    "iam": "privilege_change",
    "policy": "security_policy",
    "security_policy": "security_policy",
}


class EventIngestInput(BaseModel):
    event_id: str | None = Field(default=None, max_length=120)
    source: str = Field(min_length=1, max_length=80)
    source_type: str = Field(default="synthetic", min_length=1, max_length=64)
    event_category: str = Field(min_length=1, max_length=64)
    event_type: str = Field(min_length=1, max_length=80)
    event_timestamp: datetime | str
    severity: str = Field(min_length=1, max_length=24)
    hostname: str | None = Field(default=None, max_length=120)
    source_ip: str | None = Field(default=None, max_length=64)
    destination_ip: str | None = Field(default=None, max_length=64)
    username: str | None = Field(default=None, max_length=120)
    asset_reference: str | None = Field(default=None, max_length=160)
    raw_payload: dict[str, Any] = Field(default_factory=dict)
    is_synthetic: bool = True

    @field_validator("raw_payload")
    @classmethod
    def check_payload_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        encoded = json.dumps(value, default=str).encode("utf-8")
        if len(encoded) > settings.EVENT_MAX_PAYLOAD_BYTES:
            raise ValueError(
                f"raw_payload exceeds maximum allowed size ({settings.EVENT_MAX_PAYLOAD_BYTES} bytes)"
            )
        return value


def normalize_timestamp_utc(raw_ts: datetime | str) -> datetime:
    if isinstance(raw_ts, str):
        cleaned = raw_ts.strip()
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        parsed = datetime.fromisoformat(cleaned)
    else:
        parsed = raw_ts
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def normalize_severity(raw_severity: str) -> str:
    key = raw_severity.strip().lower()
    if key not in SEVERITY_ALIASES:
        raise ValueError(f"Unsupported severity value: '{raw_severity}'")
    return SEVERITY_ALIASES[key]


def normalize_category(raw_category: str) -> str:
    key = raw_category.strip().lower().replace(" ", "_").replace("-", "_")
    if key not in CATEGORY_ALIASES:
        raise ValueError(f"Unsupported event category: '{raw_category}'")
    return CATEGORY_ALIASES[key]


def compute_dedup_hash(
    *,
    tenant_id: str,
    event_id: str,
    source: str,
    event_category: str,
    event_type: str,
    event_timestamp: datetime,
    hostname: str | None,
    source_ip: str | None,
    username: str | None,
) -> str:
    canonical = json.dumps(
        {
            "tenant_id": tenant_id,
            "event_id": event_id,
            "source": source,
            "event_category": event_category,
            "event_type": event_type,
            "event_timestamp": event_timestamp.isoformat(),
            "hostname": hostname or "",
            "source_ip": source_ip or "",
            "username": username or "",
        },
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def normalize_and_store_event(
    db: Session,
    *,
    tenant_id: str,
    item: EventIngestInput,
) -> tuple[str, SecurityEvent | None, str | None]:
    """Validate, normalize, deduplicate, and persist a single event.

    Returns (outcome, event_or_none, error_reason) where outcome is
    'stored', 'duplicate', or 'rejected'.
    """
    try:
        norm_ts = normalize_timestamp_utc(item.event_timestamp)
        norm_sev = normalize_severity(item.severity)
        norm_cat = normalize_category(item.event_category)
    except ValueError as exc:
        return "rejected", None, str(exc)

    clean_source = item.source.strip()
    clean_source_type = item.source_type.strip().lower()
    clean_event_type = item.event_type.strip().lower()
    event_id = (item.event_id or f"EVT-{uuid.uuid4().hex[:12].upper()}").strip()

    dedup_hash = compute_dedup_hash(
        tenant_id=tenant_id,
        event_id=event_id,
        source=clean_source,
        event_category=norm_cat,
        event_type=clean_event_type,
        event_timestamp=norm_ts,
        hostname=item.hostname,
        source_ip=item.source_ip,
        username=item.username,
    )

    existing = db.scalar(
        select(SecurityEvent).where(
            SecurityEvent.tenant_id == tenant_id,
            (SecurityEvent.event_id == event_id) | (SecurityEvent.dedup_hash == dedup_hash),
        )
    )
    if existing is not None:
        return "duplicate", existing, "Duplicate event detected"

    normalized_payload: dict[str, Any] = {
        "schema_version": "1.0",
        "event_id": event_id,
        "source": clean_source,
        "source_type": clean_source_type,
        "category": norm_cat,
        "event_type": clean_event_type,
        "severity": norm_sev,
        "event_timestamp_utc": norm_ts.isoformat(),
        "entity": {
            "hostname": item.hostname,
            "username": item.username,
            "asset_reference": item.asset_reference,
        },
        "network": {
            "source_ip": item.source_ip,
            "destination_ip": item.destination_ip,
        },
        "is_synthetic": item.is_synthetic,
    }

    event_row = SecurityEvent(
        event_id=event_id,
        tenant_id=tenant_id,
        source=clean_source,
        source_type=clean_source_type,
        event_category=norm_cat,
        event_type=clean_event_type,
        event_timestamp=norm_ts,
        severity=norm_sev,
        hostname=item.hostname,
        source_ip=item.source_ip,
        destination_ip=item.destination_ip,
        username=item.username,
        asset_reference=item.asset_reference,
        raw_payload=item.raw_payload,
        normalized_payload=normalized_payload,
        correlation_id=get_correlation_id(),
        processing_status="normalized",
        is_synthetic=item.is_synthetic,
        dedup_hash=dedup_hash,
    )
    db.add(event_row)
    db.flush()
    return "stored", event_row, None


def generate_synthetic_events(count: int = 10) -> list[EventIngestInput]:
    """Generate realistic fictional security events using RFC 5737 documentation IPs."""
    templates: list[tuple[str, str, str, str, str]] = [
        ("Identity audit logs", "identity", "authentication", "mfa_challenge", "informational"),
        ("Identity audit logs", "identity", "failed_login", "invalid_password", "medium"),
        ("Identity audit logs", "identity", "successful_login", "sso_grant", "low"),
        ("Firewall logs", "network", "network_connection", "outbound_tcp", "low"),
        ("Firewall logs", "network", "firewall", "egress_blocked", "high"),
        ("Endpoint security logs", "endpoint", "endpoint_activity", "file_archive", "medium"),
        ("DNS resolver logs", "network", "dns", "nxdomain_burst", "medium"),
        ("Endpoint security logs", "endpoint", "suspicious_process", "unsigned_script", "critical"),
        ("Identity audit logs", "identity", "privilege_change", "role_grant", "high"),
        ("Cloud audit logs", "cloud", "security_policy", "bucket_policy_change", "high"),
    ]
    hosts = ["WKSTN-FIN-014", "WKSTN-OPS-009", "APP-NODE-07", "CI-RUNNER-03", "DMZ-LB-02"]
    users = ["svc-deploy@example.com", "a.nair@example.com", "m.patel@example.com", "j.doe@example.com"]
    src_ips = ["192.0.2.18", "192.0.2.53", "198.51.100.14", "198.51.100.77", "203.0.113.42"]
    dst_ips = ["192.0.2.200", "198.51.100.120", "203.0.113.99"]

    now = datetime.now(timezone.utc)
    results: list[EventIngestInput] = []
    for i in range(count):
        source, source_type, cat, evt_type, sev = templates[i % len(templates)]
        ts = now - timedelta(minutes=random.randint(1, 240))
        host = random.choice(hosts)
        user = random.choice(users)
        src_ip = random.choice(src_ips)
        dst_ip = random.choice(dst_ips)
        results.append(
            EventIngestInput(
                source=source,
                source_type=source_type,
                event_category=cat,
                event_type=evt_type,
                event_timestamp=ts.isoformat(),
                severity=sev,
                hostname=host,
                source_ip=src_ip,
                destination_ip=dst_ip,
                username=user,
                asset_reference=f"asset://{host.lower()}",
                raw_payload={
                    "generator": "rk-ares-synthetic-v1",
                    "raw_severity": sev.upper(),
                    "action": evt_type,
                    "host": host,
                    "src": src_ip,
                    "dst": dst_ip,
                    "user": user,
                    "note": "Synthetic demo event for Phase 4 ingestion testing",
                },
                is_synthetic=True,
            )
        )
    return results


def list_tenant_events(
    db: Session,
    *,
    tenant_id: str,
    page: int = 1,
    page_size: int = 20,
    severity: str | None = None,
    source: str | None = None,
    category: str | None = None,
    search: str | None = None,
    since_hours: int | None = None,
) -> tuple[list[SecurityEvent], int]:
    filters: list[Any] = [SecurityEvent.tenant_id == tenant_id]
    if severity:
        filters.append(SecurityEvent.severity == severity.strip().lower())
    if source:
        filters.append(SecurityEvent.source == source.strip())
    if category:
        filters.append(SecurityEvent.event_category == category.strip().lower())
    if since_hours and since_hours > 0:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=since_hours)
        filters.append(SecurityEvent.event_timestamp >= cutoff)
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        filters.append(
            SecurityEvent.event_id.ilike(pattern)
            | SecurityEvent.event_type.ilike(pattern)
            | SecurityEvent.source.ilike(pattern)
            | SecurityEvent.hostname.ilike(pattern)
            | SecurityEvent.username.ilike(pattern)
        )

    total = db.scalar(select(func.count(SecurityEvent.id)).where(*filters)) or 0
    rows = list(
        db.scalars(
            select(SecurityEvent)
            .where(*filters)
            .order_by(SecurityEvent.event_timestamp.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return rows, total


def get_tenant_event_summary(db: Session, *, tenant_id: str) -> dict[str, Any]:
    total = db.scalar(
        select(func.count(SecurityEvent.id)).where(SecurityEvent.tenant_id == tenant_id)
    ) or 0

    by_severity_rows = db.execute(
        select(SecurityEvent.severity, func.count(SecurityEvent.id))
        .where(SecurityEvent.tenant_id == tenant_id)
        .group_by(SecurityEvent.severity)
    ).all()

    by_category_rows = db.execute(
        select(SecurityEvent.event_category, func.count(SecurityEvent.id))
        .where(SecurityEvent.tenant_id == tenant_id)
        .group_by(SecurityEvent.event_category)
    ).all()

    sources_rows = db.execute(
        select(SecurityEvent.source)
        .where(SecurityEvent.tenant_id == tenant_id)
        .distinct()
        .order_by(SecurityEvent.source.asc())
    ).all()

    return {
        "total_events": total,
        "by_severity": {row[0]: row[1] for row in by_severity_rows},
        "by_category": {row[0]: row[1] for row in by_category_rows},
        "sources": [row[0] for row in sources_rows],
    }
