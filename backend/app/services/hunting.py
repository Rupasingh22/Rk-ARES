"""Phase 8 Threat Hunting safe structured query builder, saved queries, and CSV export.

Security guarantees:
- Strict target & field allowlist (no dynamic attribute access or raw SQL).
- Parameterized SQLAlchemy expressions only.
- Operator validation against explicit allowlist.
- Query complexity limit (max filters, max ``in`` list length).
- Bounded result limits & safe error handling.
- Mandatory tenant_id scoping on every query and mutation.
- CSV formula-injection neutralization.
"""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import time
from typing import Any

from sqlalchemy import asc, desc, func, select
from sqlalchemy.orm import InstrumentedAttribute, Session

from app.db.models import (
    HuntingQueryHistory,
    SavedHuntingQuery,
    SecurityAlert,
    SecurityEvent,
    SecurityIncident,
    ThreatIndicator,
)

SUPPORTED_OPERATORS: frozenset[str] = frozenset(
    {
        "equals",
        "not_equals",
        "contains",
        "starts_with",
        "in",
        "greater_than",
        "less_than",
    }
)

MAX_FILTERS = 10
MAX_IN_VALUES = 25
MAX_PAGE_SIZE = 100
MAX_EXPORT_ROWS = 500
MAX_VALUE_LEN = 256

# Explicit allowlist per target table mapping safe field names to SQLAlchemy columns
TARGET_CONFIG: dict[str, dict[str, Any]] = {
    "events": {
        "model": SecurityEvent,
        "ts_field": "event_timestamp",
        "default_sort": "event_timestamp",
        "fields": {
            "event_id": SecurityEvent.event_id,
            "source": SecurityEvent.source,
            "source_type": SecurityEvent.source_type,
            "event_category": SecurityEvent.event_category,
            "event_type": SecurityEvent.event_type,
            "severity": SecurityEvent.severity,
            "hostname": SecurityEvent.hostname,
            "source_ip": SecurityEvent.source_ip,
            "destination_ip": SecurityEvent.destination_ip,
            "username": SecurityEvent.username,
            "asset_reference": SecurityEvent.asset_reference,
            "processing_status": SecurityEvent.processing_status,
            "event_timestamp": SecurityEvent.event_timestamp,
        },
        "csv_columns": [
            "event_id",
            "event_timestamp",
            "severity",
            "event_category",
            "event_type",
            "source",
            "source_ip",
            "destination_ip",
            "hostname",
            "username",
            "asset_reference",
        ],
    },
    "alerts": {
        "model": SecurityAlert,
        "ts_field": "detected_at",
        "default_sort": "detected_at",
        "fields": {
            "alert_code": SecurityAlert.alert_code,
            "title": SecurityAlert.title,
            "severity": SecurityAlert.severity,
            "status": SecurityAlert.status,
            "category": SecurityAlert.category,
            "source": SecurityAlert.source,
            "source_ip": SecurityAlert.source_ip,
            "hostname": SecurityAlert.hostname,
            "username": SecurityAlert.username,
            "rule_code": SecurityAlert.rule_code,
            "rule_name": SecurityAlert.rule_name,
            "mitre_technique": SecurityAlert.mitre_technique,
            "event_count": SecurityAlert.event_count,
            "detected_at": SecurityAlert.detected_at,
        },
        "csv_columns": [
            "alert_code",
            "detected_at",
            "severity",
            "status",
            "category",
            "rule_code",
            "title",
            "source_ip",
            "hostname",
            "username",
            "mitre_technique",
            "event_count",
        ],
    },
    "indicators": {
        "model": ThreatIndicator,
        "ts_field": "last_seen_at",
        "default_sort": "last_seen_at",
        "fields": {
            "indicator_type": ThreatIndicator.indicator_type,
            "value": ThreatIndicator.value,
            "threat_category": ThreatIndicator.threat_category,
            "severity": ThreatIndicator.severity,
            "confidence": ThreatIndicator.confidence,
            "source": ThreatIndicator.source,
            "is_active": ThreatIndicator.is_active,
            "last_seen_at": ThreatIndicator.last_seen_at,
        },
        "csv_columns": [
            "indicator_type",
            "value",
            "threat_category",
            "severity",
            "confidence",
            "source",
            "is_active",
            "last_seen_at",
        ],
    },
    "incidents": {
        "model": SecurityIncident,
        "ts_field": "created_at",
        "default_sort": "created_at",
        "fields": {
            "incident_code": SecurityIncident.incident_code,
            "title": SecurityIncident.title,
            "severity": SecurityIncident.severity,
            "priority": SecurityIncident.priority,
            "category": SecurityIncident.category,
            "status": SecurityIncident.status,
            "assigned_to_email": SecurityIncident.assigned_to_email,
            "created_at": SecurityIncident.created_at,
        },
        "csv_columns": [
            "incident_code",
            "created_at",
            "severity",
            "priority",
            "status",
            "category",
            "title",
            "assigned_to_email",
        ],
    },
}

NUMERIC_FIELDS: frozenset[str] = frozenset({"event_count", "confidence"})
BOOL_FIELDS: frozenset[str] = frozenset({"is_active"})
DATETIME_FIELDS: frozenset[str] = frozenset({"event_timestamp", "detected_at", "last_seen_at", "created_at"})


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _escape_like(val: str) -> str:
    return val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _parse_scalar(field_name: str, raw: object) -> Any:
    if field_name in BOOL_FIELDS:
        if isinstance(raw, bool):
            return raw
        return str(raw).strip().lower() in ("true", "1", "yes")
    if field_name in NUMERIC_FIELDS:
        try:
            return int(raw)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Field '{field_name}' requires an integer value.") from exc
    if field_name in DATETIME_FIELDS:
        if isinstance(raw, datetime):
            return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
        text = str(raw).strip()
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError as exc:
            raise ValueError(f"Field '{field_name}' requires an ISO-8601 timestamp.") from exc
    text = str(raw)
    if len(text) > MAX_VALUE_LEN:
        raise ValueError(f"Value for field '{field_name}' exceeds maximum length ({MAX_VALUE_LEN}).")
    return text


def validate_filters(target_type: str, filters: list[dict[str, object]]) -> list[dict[str, object]]:
    if target_type not in TARGET_CONFIG:
        raise ValueError(f"Unsupported target_type '{target_type}'.")
    if len(filters) > MAX_FILTERS:
        raise ValueError(f"Query exceeds maximum complexity of {MAX_FILTERS} filters.")

    allowed_fields: dict[str, InstrumentedAttribute[Any]] = TARGET_CONFIG[target_type]["fields"]
    normalized: list[dict[str, object]] = []
    for f in filters:
        field_name = str(f.get("field", "")).strip()
        operator = str(f.get("operator", "")).strip().lower()
        value = f.get("value")
        if field_name not in allowed_fields:
            raise ValueError(f"Field '{field_name}' is not allowed for target '{target_type}'.")
        if operator not in SUPPORTED_OPERATORS:
            raise ValueError(f"Unsupported operator '{operator}'.")
        if operator == "in":
            if isinstance(value, str):
                items = [v.strip() for v in value.split(",") if v.strip()]
            elif isinstance(value, list):
                items = value
            else:
                raise ValueError("Operator 'in' requires a list of values.")
            if not items or len(items) > MAX_IN_VALUES:
                raise ValueError(f"Operator 'in' requires between 1 and {MAX_IN_VALUES} values.")
            parsed_items = [_parse_scalar(field_name, item) for item in items]
            normalized.append({"field": field_name, "operator": operator, "value": [str(x) if isinstance(x, datetime) else x for x in parsed_items]})
        else:
            if value is None or (isinstance(value, str) and value.strip() == ""):
                raise ValueError(f"Filter for '{field_name}' requires a non-empty value.")
            parsed = _parse_scalar(field_name, value)
            normalized.append({"field": field_name, "operator": operator, "value": parsed.isoformat() if isinstance(parsed, datetime) else parsed})
    return normalized


def _build_predicate(col: InstrumentedAttribute[Any], field_name: str, operator: str, value: object) -> Any:
    if operator == "equals":
        return col == _parse_scalar(field_name, value)
    if operator == "not_equals":
        return col != _parse_scalar(field_name, value)
    if operator == "contains":
        if field_name in NUMERIC_FIELDS or field_name in BOOL_FIELDS or field_name in DATETIME_FIELDS:
            raise ValueError(f"Operator 'contains' is only supported on text fields.")
        escaped = _escape_like(str(value))
        return col.ilike(f"%{escaped}%", escape="\\")
    if operator == "starts_with":
        if field_name in NUMERIC_FIELDS or field_name in BOOL_FIELDS or field_name in DATETIME_FIELDS:
            raise ValueError(f"Operator 'starts_with' is only supported on text fields.")
        escaped = _escape_like(str(value))
        return col.ilike(f"{escaped}%", escape="\\")
    if operator == "in":
        if not isinstance(value, list):
            raise ValueError("Operator 'in' requires a list.")
        return col.in_([_parse_scalar(field_name, v) for v in value])
    if operator == "greater_than":
        return col > _parse_scalar(field_name, value)
    if operator == "less_than":
        return col < _parse_scalar(field_name, value)
    raise ValueError(f"Unsupported operator '{operator}'.")


def _serialize_row(target_type: str, obj: Any) -> dict[str, object]:
    def _iso(v: Any) -> Any:
        if isinstance(v, datetime):
            return v.astimezone(timezone.utc).isoformat() if v.tzinfo else v.replace(tzinfo=timezone.utc).isoformat()
        return v

    if target_type == "events":
        return {
            "id": obj.id,
            "event_id": obj.event_id,
            "event_timestamp": _iso(obj.event_timestamp),
            "severity": obj.severity,
            "event_category": obj.event_category,
            "event_type": obj.event_type,
            "source": obj.source,
            "source_ip": obj.source_ip,
            "destination_ip": obj.destination_ip,
            "hostname": obj.hostname,
            "username": obj.username,
            "asset_reference": obj.asset_reference,
            "processing_status": obj.processing_status,
        }
    if target_type == "alerts":
        return {
            "id": obj.id,
            "alert_code": obj.alert_code,
            "detected_at": _iso(obj.detected_at),
            "severity": obj.severity,
            "status": obj.status,
            "category": obj.category,
            "rule_code": obj.rule_code,
            "rule_name": obj.rule_name,
            "title": obj.title,
            "source_ip": obj.source_ip,
            "hostname": obj.hostname,
            "username": obj.username,
            "mitre_technique": obj.mitre_technique,
            "event_count": obj.event_count,
        }
    if target_type == "indicators":
        return {
            "id": obj.id,
            "indicator_type": obj.indicator_type,
            "value": obj.value,
            "threat_category": obj.threat_category,
            "severity": obj.severity,
            "confidence": obj.confidence,
            "source": obj.source,
            "is_active": obj.is_active,
            "last_seen_at": _iso(obj.last_seen_at),
        }
    return {
        "id": obj.id,
        "incident_code": obj.incident_code,
        "created_at": _iso(obj.created_at),
        "severity": obj.severity,
        "priority": obj.priority,
        "status": obj.status,
        "category": obj.category,
        "title": obj.title,
        "assigned_to_email": obj.assigned_to_email,
    }


def execute_hunting_query(
    db: Session,
    *,
    tenant_id: str,
    target_type: str,
    filters: list[dict[str, object]],
    sort_by: str | None = None,
    sort_dir: str = "desc",
    start: datetime | None = None,
    end: datetime | None = None,
    page: int = 1,
    page_size: int = 25,
    actor_user_id: str | None = None,
    actor_email: str | None = None,
    saved_query_id: str | None = None,
    record_history: bool = True,
) -> dict[str, object]:
    """Execute a safe parameterized structured hunting query."""
    validated_filters = validate_filters(target_type, filters)
    cfg = TARGET_CONFIG[target_type]
    model = cfg["model"]
    fields: dict[str, InstrumentedAttribute[Any]] = cfg["fields"]
    ts_col = fields[cfg["ts_field"]]

    safe_page = max(1, page)
    safe_page_size = min(max(1, page_size), MAX_PAGE_SIZE)

    sort_key = sort_by if (sort_by and sort_by in fields) else cfg["default_sort"]
    order_col = fields[sort_key]
    order_expr = asc(order_col) if sort_dir.lower() == "asc" else desc(order_col)

    predicates: list[Any] = [model.tenant_id == tenant_id]
    if start is not None:
        s = start if start.tzinfo else start.replace(tzinfo=timezone.utc)
        predicates.append(ts_col >= s)
    if end is not None:
        e = end if end.tzinfo else end.replace(tzinfo=timezone.utc)
        predicates.append(ts_col <= e)
    for f in validated_filters:
        col = fields[str(f["field"])]
        predicates.append(_build_predicate(col, str(f["field"]), str(f["operator"]), f["value"]))

    t0 = time.perf_counter()
    total = int(db.scalar(select(func.count(model.id)).where(*predicates)) or 0)
    rows = list(
        db.scalars(
            select(model)
            .where(*predicates)
            .order_by(order_expr)
            .offset((safe_page - 1) * safe_page_size)
            .limit(safe_page_size)
        )
    )
    duration_ms = int((time.perf_counter() - t0) * 1000)

    if record_history:
        hist = HuntingQueryHistory(
            tenant_id=tenant_id,
            saved_query_id=saved_query_id,
            target_type=target_type,
            filters=validated_filters,
            result_count=total,
            duration_ms=duration_ms,
            executed_by_user_id=actor_user_id,
            executed_by_email=actor_email,
            executed_at=_utcnow(),
        )
        db.add(hist)
        db.commit()

    return {
        "target_type": target_type,
        "items": [_serialize_row(target_type, obj) for obj in rows],
        "total": total,
        "page": safe_page,
        "page_size": safe_page_size,
        "duration_ms": duration_ms,
        "applied_filters": validated_filters,
        "sort_by": sort_key,
        "sort_dir": "asc" if sort_dir.lower() == "asc" else "desc",
    }


def sanitize_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula injection (CWE-1236)."""
    if value is None:
        return ""
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def export_hunting_csv(
    db: Session,
    *,
    tenant_id: str,
    target_type: str,
    filters: list[dict[str, object]],
    sort_by: str | None = None,
    sort_dir: str = "desc",
    start: datetime | None = None,
    end: datetime | None = None,
) -> tuple[str, int]:
    """Export authorized hunting query results to a formula-safe CSV string."""
    result = execute_hunting_query(
        db,
        tenant_id=tenant_id,
        target_type=target_type,
        filters=filters,
        sort_by=sort_by,
        sort_dir=sort_dir,
        start=start,
        end=end,
        page=1,
        page_size=MAX_EXPORT_ROWS,
        record_history=False,
    )
    # Re-fetch up to MAX_EXPORT_ROWS safely
    cfg = TARGET_CONFIG[target_type]
    model = cfg["model"]
    fields: dict[str, InstrumentedAttribute[Any]] = cfg["fields"]
    ts_col = fields[cfg["ts_field"]]
    validated_filters = validate_filters(target_type, filters)
    predicates: list[Any] = [model.tenant_id == tenant_id]
    if start is not None:
        predicates.append(ts_col >= (start if start.tzinfo else start.replace(tzinfo=timezone.utc)))
    if end is not None:
        predicates.append(ts_col <= (end if end.tzinfo else end.replace(tzinfo=timezone.utc)))
    for f in validated_filters:
        predicates.append(
            _build_predicate(fields[str(f["field"])], str(f["field"]), str(f["operator"]), f["value"])
        )
    sort_key = sort_by if (sort_by and sort_by in fields) else cfg["default_sort"]
    order_expr = asc(fields[sort_key]) if sort_dir.lower() == "asc" else desc(fields[sort_key])
    rows = list(db.scalars(select(model).where(*predicates).order_by(order_expr).limit(MAX_EXPORT_ROWS)))
    serialized = [_serialize_row(target_type, r) for r in rows]

    columns: list[str] = cfg["csv_columns"]
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(columns)
    for item in serialized:
        writer.writerow([sanitize_csv_cell(item.get(col, "")) for col in columns])
    return buf.getvalue(), len(serialized)


def get_hunting_schema() -> dict[str, object]:
    """Return allowed targets, fields, and operators for the query builder UI."""
    return {
        "operators": sorted(SUPPORTED_OPERATORS),
        "max_filters": MAX_FILTERS,
        "max_page_size": MAX_PAGE_SIZE,
        "max_export_rows": MAX_EXPORT_ROWS,
        "targets": {
            key: {
                "fields": sorted(cfg["fields"].keys()),
                "default_sort": cfg["default_sort"],
            }
            for key, cfg in TARGET_CONFIG.items()
        },
    }


def list_saved_queries(db: Session, *, tenant_id: str) -> list[SavedHuntingQuery]:
    return list(
        db.scalars(
            select(SavedHuntingQuery)
            .where(SavedHuntingQuery.tenant_id == tenant_id)
            .order_by(SavedHuntingQuery.updated_at.desc())
        )
    )


def create_saved_query(
    db: Session,
    *,
    tenant_id: str,
    name: str,
    description: str,
    target_type: str,
    filters: list[dict[str, object]],
    sort_by: str,
    sort_dir: str,
    actor_user_id: str,
    actor_email: str,
) -> SavedHuntingQuery:
    validated_filters = validate_filters(target_type, filters)
    cfg = TARGET_CONFIG[target_type]
    safe_sort = sort_by if sort_by in cfg["fields"] else cfg["default_sort"]
    safe_dir = "asc" if sort_dir.lower() == "asc" else "desc"
    obj = SavedHuntingQuery(
        tenant_id=tenant_id,
        name=name.strip(),
        description=description.strip(),
        target_type=target_type,
        filters=validated_filters,
        sort_by=safe_sort,
        sort_dir=safe_dir,
        created_by_user_id=actor_user_id,
        created_by_email=actor_email,
    )
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


def update_saved_query(
    db: Session,
    *,
    tenant_id: str,
    query_id: str,
    name: str | None = None,
    description: str | None = None,
    target_type: str | None = None,
    filters: list[dict[str, object]] | None = None,
    sort_by: str | None = None,
    sort_dir: str | None = None,
) -> SavedHuntingQuery | None:
    obj = db.scalar(
        select(SavedHuntingQuery).where(
            SavedHuntingQuery.id == query_id,
            SavedHuntingQuery.tenant_id == tenant_id,
        )
    )
    if not obj:
        return None
    next_target = target_type if target_type is not None else obj.target_type
    if next_target not in TARGET_CONFIG:
        raise ValueError(f"Unsupported target_type '{next_target}'.")
    if filters is not None:
        obj.filters = validate_filters(next_target, filters)
    elif target_type is not None and target_type != obj.target_type:
        obj.filters = validate_filters(next_target, obj.filters)
    obj.target_type = next_target
    if name is not None:
        obj.name = name.strip()
    if description is not None:
        obj.description = description.strip()
    if sort_by is not None and sort_by in TARGET_CONFIG[next_target]["fields"]:
        obj.sort_by = sort_by
    if sort_dir is not None:
        obj.sort_dir = "asc" if sort_dir.lower() == "asc" else "desc"
    obj.updated_at = _utcnow()
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


def delete_saved_query(db: Session, *, tenant_id: str, query_id: str) -> bool:
    obj = db.scalar(
        select(SavedHuntingQuery).where(
            SavedHuntingQuery.id == query_id,
            SavedHuntingQuery.tenant_id == tenant_id,
        )
    )
    if not obj:
        return False
    db.delete(obj)
    db.commit()
    return True


def list_query_history(
    db: Session, *, tenant_id: str, limit: int = 50
) -> list[HuntingQueryHistory]:
    return list(
        db.scalars(
            select(HuntingQueryHistory)
            .where(HuntingQueryHistory.tenant_id == tenant_id)
            .order_by(HuntingQueryHistory.executed_at.desc())
            .limit(min(max(1, limit), 200))
        )
    )
