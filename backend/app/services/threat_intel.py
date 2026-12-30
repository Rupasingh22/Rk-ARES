"""Phase 6 Threat Intelligence Indicator management, correlation, and extensible provider abstraction."""

from abc import ABC, abstractmethod
from datetime import datetime, timezone
import ipaddress
import json
import re
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.core.config import settings
from app.db.models import (
    AlertIndicatorMatch,
    EventIndicatorMatch,
    SecurityAlert,
    SecurityEvent,
    ThreatIndicator,
)

VALID_INDICATOR_TYPES = ("ip", "domain", "url", "hash")
VALID_SEVERITIES = ("critical", "high", "medium", "low", "informational")

_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_HASH_RE = re.compile(r"^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class BaseThreatIntelProvider(ABC):
    """Extensible interface for future external threat intelligence integrations (e.g. STIX/TAXII)."""

    @property
    @abstractmethod
    def provider_name(self) -> str: ...

    @abstractmethod
    def is_configured(self) -> bool: ...

    @abstractmethod
    def lookup_indicator(self, indicator_type: str, value: str) -> dict[str, Any] | None: ...


class UnconfiguredThreatIntelProvider(BaseThreatIntelProvider):
    @property
    def provider_name(self) -> str:
        return "none"

    def is_configured(self) -> bool:
        return False

    def lookup_indicator(self, indicator_type: str, value: str) -> dict[str, Any] | None:
        return None


def get_threat_intel_provider() -> BaseThreatIntelProvider:
    # Future external providers can be registered here via settings.THREAT_INTEL_PROVIDER
    _ = settings.THREAT_INTEL_PROVIDER
    return UnconfiguredThreatIntelProvider()


def normalize_and_validate_indicator(indicator_type: str, raw_value: str) -> tuple[str, str]:
    itype = indicator_type.strip().lower()
    if itype not in VALID_INDICATOR_TYPES:
        raise ValueError(f"indicator_type must be one of: {', '.join(VALID_INDICATOR_TYPES)}")
    val = raw_value.strip()
    if not val:
        raise ValueError("Indicator value cannot be empty")

    if itype == "ip":
        parsed = ipaddress.ip_address(val)
        return itype, str(parsed)
    if itype == "domain":
        lowered = val.lower().rstrip(".")
        if not _DOMAIN_RE.match(lowered):
            raise ValueError(f"Invalid domain indicator: '{raw_value}'")
        return itype, lowered
    if itype == "url":
        if not (val.startswith("http://") or val.startswith("https://")):
            raise ValueError("URL indicator must start with http:// or https://")
        return itype, val
    if itype == "hash":
        lowered = val.lower()
        if not _HASH_RE.match(lowered):
            raise ValueError("Hash indicator must be a valid MD5 (32), SHA-1 (40), or SHA-256 (64) hex digest")
        return itype, lowered
    return itype, val


def create_indicator(
    db: Session,
    *,
    tenant_id: str,
    actor_user_id: str,
    indicator_type: str,
    value: str,
    threat_category: str,
    severity: str,
    confidence: int,
    source: str,
    description: str,
    is_active: bool = True,
    expires_at: datetime | None = None,
) -> ThreatIndicator:
    itype, norm_val = normalize_and_validate_indicator(indicator_type, value)
    now = _utcnow()
    ind = ThreatIndicator(
        tenant_id=tenant_id,
        indicator_type=itype,
        value=norm_val,
        threat_category=threat_category.strip().lower(),
        severity=severity.strip().lower(),
        confidence=max(0, min(100, confidence)),
        source=source.strip() or "Manual Entry",
        description=description.strip(),
        is_active=is_active,
        first_seen_at=now,
        last_seen_at=now,
        expires_at=_as_utc(expires_at) if expires_at else None,
        created_by_user_id=actor_user_id,
        updated_by_user_id=actor_user_id,
    )
    db.add(ind)
    db.commit()
    db.refresh(ind)
    return ind


def update_indicator(
    db: Session,
    *,
    indicator: ThreatIndicator,
    actor_user_id: str,
    updates: dict[str, Any],
) -> ThreatIndicator:
    for field in ("threat_category", "severity", "confidence", "source", "description", "is_active", "expires_at"):
        if field not in updates:
            continue
        val = updates[field]
        if field in ("threat_category", "severity") and isinstance(val, str):
            val = val.strip().lower()
        elif field == "confidence" and val is not None:
            val = max(0, min(100, int(val)))
        elif field in ("source", "description") and isinstance(val, str):
            val = val.strip()
        elif field == "expires_at" and isinstance(val, datetime):
            val = _as_utc(val)
        setattr(indicator, field, val)
    indicator.updated_by_user_id = actor_user_id
    indicator.updated_at = _utcnow()
    db.add(indicator)
    db.commit()
    db.refresh(indicator)
    return indicator


def delete_indicator(db: Session, *, indicator: ThreatIndicator) -> None:
    db.delete(indicator)
    db.commit()


def list_indicators(
    db: Session,
    *,
    tenant_id: str,
    indicator_type: str | None = None,
    severity: str | None = None,
    threat_category: str | None = None,
    is_active: bool | None = None,
    search: str | None = None,
    page: int = 1,
    page_size: int = 25,
) -> tuple[list[ThreatIndicator], int]:
    filters: list[Any] = [ThreatIndicator.tenant_id == tenant_id]
    if indicator_type and indicator_type != "all":
        filters.append(ThreatIndicator.indicator_type == indicator_type.strip().lower())
    if severity and severity != "all":
        filters.append(ThreatIndicator.severity == severity.strip().lower())
    if threat_category and threat_category != "all":
        filters.append(ThreatIndicator.threat_category == threat_category.strip().lower())
    if is_active is not None:
        filters.append(ThreatIndicator.is_active == is_active)
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        filters.append(
            ThreatIndicator.value.ilike(pattern)
            | ThreatIndicator.threat_category.ilike(pattern)
            | ThreatIndicator.source.ilike(pattern)
            | ThreatIndicator.description.ilike(pattern)
        )

    total = db.scalar(select(func.count(ThreatIndicator.id)).where(*filters)) or 0
    rows = list(
        db.scalars(
            select(ThreatIndicator)
            .where(*filters)
            .order_by(ThreatIndicator.is_active.desc(), ThreatIndicator.updated_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return rows, total


def get_indicator(
    db: Session,
    *,
    tenant_id: str,
    indicator_id: str,
) -> ThreatIndicator | None:
    return db.scalar(
        select(ThreatIndicator).where(
            ThreatIndicator.tenant_id == tenant_id,
            ThreatIndicator.id == indicator_id,
        )
    )


def get_indicator_match_counts(db: Session, *, tenant_id: str) -> tuple[dict[str, int], dict[str, int]]:
    alert_rows = db.execute(
        select(AlertIndicatorMatch.indicator_id, func.count(AlertIndicatorMatch.id))
        .where(AlertIndicatorMatch.tenant_id == tenant_id)
        .group_by(AlertIndicatorMatch.indicator_id)
    ).all()
    event_rows = db.execute(
        select(EventIndicatorMatch.indicator_id, func.count(EventIndicatorMatch.id))
        .where(EventIndicatorMatch.tenant_id == tenant_id)
        .group_by(EventIndicatorMatch.indicator_id)
    ).all()
    return (
        {str(r[0]): int(r[1]) for r in alert_rows},
        {str(r[0]): int(r[1]) for r in event_rows},
    )


def _is_indicator_usable(ind: ThreatIndicator, now: datetime) -> bool:
    if not ind.is_active:
        return False
    if ind.expires_at is not None and _as_utc(ind.expires_at) <= now:
        return False
    return True


def correlate_indicator_across_tenant(
    db: Session,
    *,
    tenant_id: str,
    indicator: ThreatIndicator,
) -> tuple[int, int]:
    """Correlate a single active indicator against existing tenant alerts and events.

    Returns (new_alert_matches, new_event_matches).
    """
    now = _utcnow()
    if not _is_indicator_usable(indicator, now):
        return 0, 0

    needle = indicator.value.lower()
    new_event_matches = 0
    new_alert_matches = 0

    existing_evt_ids = set(
        db.scalars(
            select(EventIndicatorMatch.security_event_id).where(
                EventIndicatorMatch.tenant_id == tenant_id,
                EventIndicatorMatch.indicator_id == indicator.id,
            )
        )
    )
    events = list(db.scalars(select(SecurityEvent).where(SecurityEvent.tenant_id == tenant_id)))
    for evt in events:
        if evt.id in existing_evt_ids:
            continue
        matched_field: str | None = None
        if indicator.indicator_type == "ip":
            if (evt.source_ip or "").lower() == needle:
                matched_field = "source_ip"
            elif (evt.destination_ip or "").lower() == needle:
                matched_field = "destination_ip"
        else:
            payload_text = json.dumps(evt.raw_payload, default=str).lower()
            if needle in payload_text:
                matched_field = f"raw_payload.{indicator.indicator_type}"
            elif evt.hostname and indicator.indicator_type == "domain" and needle in evt.hostname.lower():
                matched_field = "hostname"

        if matched_field:
            db.add(
                EventIndicatorMatch(
                    tenant_id=tenant_id,
                    security_event_id=evt.id,
                    indicator_id=indicator.id,
                    matched_field=matched_field,
                    matched_value=indicator.value,
                )
            )
            new_event_matches += 1

    existing_alert_ids = set(
        db.scalars(
            select(AlertIndicatorMatch.alert_id).where(
                AlertIndicatorMatch.tenant_id == tenant_id,
                AlertIndicatorMatch.indicator_id == indicator.id,
            )
        )
    )
    alerts = list(db.scalars(select(SecurityAlert).where(SecurityAlert.tenant_id == tenant_id)))
    for alert in alerts:
        if alert.id in existing_alert_ids:
            continue
        matched_field = None
        if indicator.indicator_type == "ip" and (alert.source_ip or "").lower() == needle:
            matched_field = "source_ip"
        elif indicator.indicator_type == "domain" and (
            (alert.hostname and needle in alert.hostname.lower())
            or (alert.username and needle in alert.username.lower())
        ):
            matched_field = "entity_domain"
        elif needle in (alert.title or "").lower() or needle in (alert.description or "").lower():
            matched_field = "alert_text"

        if matched_field:
            db.add(
                AlertIndicatorMatch(
                    tenant_id=tenant_id,
                    alert_id=alert.id,
                    indicator_id=indicator.id,
                    matched_field=matched_field,
                    matched_value=indicator.value,
                )
            )
            new_alert_matches += 1

    if new_alert_matches > 0 or new_event_matches > 0:
        indicator.last_seen_at = now
        db.add(indicator)
        db.commit()
    return new_alert_matches, new_event_matches


def get_alert_indicator_matches(
    db: Session,
    *,
    tenant_id: str,
    alert_id: str,
) -> list[AlertIndicatorMatch]:
    return list(
        db.scalars(
            select(AlertIndicatorMatch)
            .options(joinedload(AlertIndicatorMatch.indicator))
            .where(
                AlertIndicatorMatch.tenant_id == tenant_id,
                AlertIndicatorMatch.alert_id == alert_id,
            )
        )
    )


def get_indicator_correlations(
    db: Session,
    *,
    tenant_id: str,
    indicator_id: str,
) -> tuple[list[AlertIndicatorMatch], list[EventIndicatorMatch]]:
    alert_matches = list(
        db.scalars(
            select(AlertIndicatorMatch)
            .options(joinedload(AlertIndicatorMatch.alert))
            .where(
                AlertIndicatorMatch.tenant_id == tenant_id,
                AlertIndicatorMatch.indicator_id == indicator_id,
            )
        )
    )
    event_matches = list(
        db.scalars(
            select(EventIndicatorMatch)
            .options(joinedload(EventIndicatorMatch.security_event))
            .where(
                EventIndicatorMatch.tenant_id == tenant_id,
                EventIndicatorMatch.indicator_id == indicator_id,
            )
        )
    )
    return alert_matches, event_matches


def get_indicator_summary(db: Session, *, tenant_id: str) -> dict[str, Any]:
    total = db.scalar(
        select(func.count(ThreatIndicator.id)).where(ThreatIndicator.tenant_id == tenant_id)
    ) or 0
    active = db.scalar(
        select(func.count(ThreatIndicator.id)).where(
            ThreatIndicator.tenant_id == tenant_id,
            ThreatIndicator.is_active.is_(True),
        )
    ) or 0
    by_type_rows = db.execute(
        select(ThreatIndicator.indicator_type, func.count(ThreatIndicator.id))
        .where(ThreatIndicator.tenant_id == tenant_id)
        .group_by(ThreatIndicator.indicator_type)
    ).all()
    by_sev_rows = db.execute(
        select(ThreatIndicator.severity, func.count(ThreatIndicator.id))
        .where(ThreatIndicator.tenant_id == tenant_id)
        .group_by(ThreatIndicator.severity)
    ).all()
    total_alert_matches = db.scalar(
        select(func.count(AlertIndicatorMatch.id)).where(AlertIndicatorMatch.tenant_id == tenant_id)
    ) or 0
    total_event_matches = db.scalar(
        select(func.count(EventIndicatorMatch.id)).where(EventIndicatorMatch.tenant_id == tenant_id)
    ) or 0

    provider = get_threat_intel_provider()
    return {
        "total_indicators": total,
        "active_indicators": active,
        "by_type": {str(r[0]): int(r[1]) for r in by_type_rows},
        "by_severity": {str(r[0]): int(r[1]) for r in by_sev_rows},
        "total_alert_matches": total_alert_matches,
        "total_event_matches": total_event_matches,
        "external_provider": provider.provider_name,
        "external_provider_configured": provider.is_configured(),
    }
