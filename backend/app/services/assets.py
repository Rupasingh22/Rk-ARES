"""Phase 10 Enterprise Asset Inventory & Passive Discovery service."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import uuid

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    AssetDiscoveryCandidate,
    AssetObservation,
    AssetRelationship,
    AssetVulnerability,
    ManagedAsset,
    SecurityAlert,
    SecurityEntity,
    SecurityEvent,
    Vulnerability,
)

ASSET_TYPES: frozenset[str] = frozenset(
    {
        "server",
        "workstation",
        "laptop",
        "cloud_resource",
        "network_device",
        "application",
        "database",
        "container",
        "service_account",
        "other",
    }
)
CRITICALITIES: frozenset[str] = frozenset({"low", "medium", "high", "critical"})
ASSET_STATUSES: frozenset[str] = frozenset({"active", "inactive", "decommissioned", "archived"})
MAX_IMPORT_ROWS = 250


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _new_asset_ref() -> str:
    return f"AST-{uuid.uuid4().hex[:8].upper()}"


def list_assets(
    db: Session,
    *,
    tenant_id: str,
    asset_type: str | None = None,
    criticality: str | None = None,
    status: str | None = None,
    search: str | None = None,
    page: int = 1,
    page_size: int = 25,
) -> tuple[list[ManagedAsset], int]:
    preds = [ManagedAsset.tenant_id == tenant_id]
    if asset_type and asset_type != "all":
        preds.append(ManagedAsset.asset_type == asset_type)
    if criticality and criticality != "all":
        preds.append(ManagedAsset.criticality == criticality)
    if status and status != "all":
        preds.append(ManagedAsset.status == status)
    if search and search.strip():
        escaped = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pat = f"%{escaped}%"
        preds.append(
            or_(
                ManagedAsset.name.ilike(pat, escape="\\"),
                ManagedAsset.asset_ref.ilike(pat, escape="\\"),
                ManagedAsset.hostname.ilike(pat, escape="\\"),
                ManagedAsset.ip_address.ilike(pat, escape="\\"),
            )
        )
    safe_page = max(1, page)
    safe_size = min(max(1, page_size), 100)
    total = int(db.scalar(select(func.count(ManagedAsset.id)).where(*preds)) or 0)
    items = list(
        db.scalars(
            select(ManagedAsset)
            .where(*preds)
            .order_by(ManagedAsset.updated_at.desc())
            .offset((safe_page - 1) * safe_size)
            .limit(safe_size)
        )
    )
    return items, total


def create_asset(
    db: Session,
    *,
    tenant_id: str,
    name: str,
    asset_type: str = "server",
    asset_ref: str | None = None,
    hostname: str | None = None,
    ip_address: str | None = None,
    environment: str = "production",
    business_owner: str | None = None,
    department: str | None = None,
    criticality: str = "medium",
    operating_system: str | None = None,
    data_sensitivity: str = "internal",
    external_exposure: bool = False,
    discovery_source: str = "manual",
    is_verified: bool = True,
    tags: list[str] | None = None,
    description: str = "",
) -> ManagedAsset:
    clean_type = asset_type.strip().lower()
    if clean_type not in ASSET_TYPES:
        raise ValueError(f"Unsupported asset_type '{asset_type}'.")
    clean_crit = criticality.strip().lower()
    if clean_crit not in CRITICALITIES:
        raise ValueError(f"Unsupported criticality '{criticality}'.")
    ref = (asset_ref or _new_asset_ref()).strip()[:80]
    existing = db.scalar(
        select(ManagedAsset).where(
            ManagedAsset.tenant_id == tenant_id,
            ManagedAsset.asset_ref == ref,
        )
    )
    if existing:
        raise ValueError(f"Asset with reference '{ref}' already exists in this tenant.")
    now = _utcnow()
    asset = ManagedAsset(
        tenant_id=tenant_id,
        asset_ref=ref,
        name=name.strip()[:200],
        asset_type=clean_type,
        hostname=hostname.strip()[:160] if hostname else None,
        ip_address=ip_address.strip()[:64] if ip_address else None,
        environment=environment.strip()[:40] or "production",
        business_owner=business_owner.strip()[:160] if business_owner else None,
        department=department.strip()[:120] if department else None,
        criticality=clean_crit,
        status="active",
        operating_system=operating_system.strip()[:120] if operating_system else None,
        data_sensitivity=data_sensitivity.strip()[:32] or "internal",
        external_exposure=bool(external_exposure),
        discovery_source=discovery_source.strip()[:48] or "manual",
        is_verified=bool(is_verified),
        tags=[t.strip()[:40] for t in (tags or [])[:20] if t.strip()],
        description=description.strip()[:2000],
        first_seen_at=now,
        last_seen_at=now,
        created_at=now,
        updated_at=now,
    )
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


def get_asset(db: Session, *, tenant_id: str, asset_ref_or_id: str) -> ManagedAsset | None:
    return db.scalar(
        select(ManagedAsset).where(
            ManagedAsset.tenant_id == tenant_id,
            or_(ManagedAsset.id == asset_ref_or_id, ManagedAsset.asset_ref == asset_ref_or_id),
        )
    )


def update_asset(
    db: Session,
    *,
    tenant_id: str,
    asset_ref_or_id: str,
    updates: dict[str, object],
) -> ManagedAsset | None:
    asset = get_asset(db, tenant_id=tenant_id, asset_ref_or_id=asset_ref_or_id)
    if not asset:
        return None
    for field in (
        "name",
        "hostname",
        "ip_address",
        "environment",
        "business_owner",
        "department",
        "operating_system",
        "data_sensitivity",
        "description",
    ):
        if field in updates and updates[field] is not None:
            setattr(asset, field, str(updates[field]).strip())
    if "asset_type" in updates and updates["asset_type"] is not None:
        t = str(updates["asset_type"]).strip().lower()
        if t not in ASSET_TYPES:
            raise ValueError(f"Unsupported asset_type '{t}'.")
        asset.asset_type = t
    if "criticality" in updates and updates["criticality"] is not None:
        c = str(updates["criticality"]).strip().lower()
        if c not in CRITICALITIES:
            raise ValueError(f"Unsupported criticality '{c}'.")
        asset.criticality = c
    if "status" in updates and updates["status"] is not None:
        s = str(updates["status"]).strip().lower()
        if s not in ASSET_STATUSES:
            raise ValueError(f"Unsupported status '{s}'.")
        asset.status = s
    if "external_exposure" in updates and updates["external_exposure"] is not None:
        asset.external_exposure = bool(updates["external_exposure"])
    if "is_verified" in updates and updates["is_verified"] is not None:
        asset.is_verified = bool(updates["is_verified"])
    if "tags" in updates and isinstance(updates["tags"], list):
        asset.tags = [str(t).strip()[:40] for t in updates["tags"][:20] if str(t).strip()]
    asset.updated_at = _utcnow()
    db.commit()
    db.refresh(asset)
    return asset


def get_asset_detail(db: Session, *, tenant_id: str, asset_ref_or_id: str) -> dict[str, object] | None:
    asset = get_asset(db, tenant_id=tenant_id, asset_ref_or_id=asset_ref_or_id)
    if not asset:
        return None
    vuln_ids = list(
        db.scalars(
            select(AssetVulnerability.vulnerability_id).where(
                AssetVulnerability.tenant_id == tenant_id,
                AssetVulnerability.asset_id == asset.id,
            )
        )
    )
    vulns = (
        list(
            db.scalars(
                select(Vulnerability).where(
                    Vulnerability.tenant_id == tenant_id,
                    Vulnerability.id.in_(vuln_ids),
                )
            )
        )
        if vuln_ids
        else []
    )
    alert_preds = [SecurityAlert.tenant_id == tenant_id]
    match_clauses = []
    if asset.hostname:
        match_clauses.append(SecurityAlert.hostname == asset.hostname)
    if asset.ip_address:
        match_clauses.append(SecurityAlert.source_ip == asset.ip_address)
    alerts = (
        list(
            db.scalars(
                select(SecurityAlert)
                .where(*alert_preds, or_(*match_clauses))
                .order_by(SecurityAlert.detected_at.desc())
                .limit(20)
            )
        )
        if match_clauses
        else []
    )
    obs = list(
        db.scalars(
            select(AssetObservation)
            .where(AssetObservation.tenant_id == tenant_id, AssetObservation.asset_id == asset.id)
            .order_by(AssetObservation.observed_at.desc())
            .limit(20)
        )
    )
    rels = list(
        db.scalars(
            select(AssetRelationship)
            .where(AssetRelationship.tenant_id == tenant_id, AssetRelationship.asset_id == asset.id)
            .limit(30)
        )
    )
    return {
        "asset": asset,
        "vulnerabilities": vulns,
        "alerts": alerts,
        "observations": obs,
        "relationships": rels,
    }


def import_assets_csv(
    db: Session,
    *,
    tenant_id: str,
    csv_text: str,
    dry_run: bool = False,
) -> dict[str, object]:
    """Validate and optionally bulk-import assets from CSV (bounded to MAX_IMPORT_ROWS)."""
    reader = csv.DictReader(io.StringIO(csv_text))
    rows = list(reader)
    if len(rows) > MAX_IMPORT_ROWS:
        raise ValueError(f"CSV import exceeds maximum of {MAX_IMPORT_ROWS} rows.")

    errors: list[dict[str, object]] = []
    created_count = 0
    duplicate_count = 0
    preview: list[dict[str, object]] = []

    for idx, row in enumerate(rows, start=2):
        name = (row.get("name") or "").strip()
        ref = (row.get("asset_ref") or "").strip()
        atype = (row.get("asset_type") or "server").strip().lower()
        crit = (row.get("criticality") or "medium").strip().lower()
        if not name:
            errors.append({"row": idx, "error": "Missing required 'name' column."})
            continue
        if atype not in ASSET_TYPES:
            errors.append({"row": idx, "error": f"Invalid asset_type '{atype}'."})
            continue
        if crit not in CRITICALITIES:
            errors.append({"row": idx, "error": f"Invalid criticality '{crit}'."})
            continue

        dup = None
        if ref:
            dup = db.scalar(
                select(ManagedAsset).where(ManagedAsset.tenant_id == tenant_id, ManagedAsset.asset_ref == ref)
            )
        if dup:
            duplicate_count += 1
            continue

        preview.append({"row": idx, "asset_ref": ref or "(auto)", "name": name, "asset_type": atype, "criticality": crit})
        if not dry_run:
            create_asset(
                db,
                tenant_id=tenant_id,
                name=name,
                asset_ref=ref or None,
                asset_type=atype,
                hostname=(row.get("hostname") or None),
                ip_address=(row.get("ip_address") or None),
                environment=(row.get("environment") or "production"),
                business_owner=(row.get("business_owner") or None),
                department=(row.get("department") or None),
                criticality=crit,
                operating_system=(row.get("operating_system") or None),
                discovery_source="csv_import",
                is_verified=False,
            )
            created_count += 1

    return {
        "dry_run": dry_run,
        "total_rows": len(rows),
        "created_count": created_count,
        "duplicate_count": duplicate_count,
        "error_count": len(errors),
        "errors": errors[:50],
        "preview": preview[:50],
    }


def run_passive_discovery(db: Session, *, tenant_id: str) -> dict[str, int]:
    """Passively discover hostnames and IPs from existing events and entities (NO network scanning)."""
    now = _utcnow()
    discovered = 0
    updated = 0

    def _upsert_candidate(ident_type: str, ident_val: str, source: str, evidence_ref: str | None) -> None:
        nonlocal discovered, updated
        val = ident_val.strip()[:255]
        if not val:
            return
        existing = db.scalar(
            select(AssetDiscoveryCandidate).where(
                AssetDiscoveryCandidate.tenant_id == tenant_id,
                AssetDiscoveryCandidate.identifier_type == ident_type,
                AssetDiscoveryCandidate.identifier_value == val,
            )
        )
        if existing:
            existing.observation_count += 1
            existing.last_seen_at = now
            updated += 1
        else:
            db.add(
                AssetDiscoveryCandidate(
                    tenant_id=tenant_id,
                    identifier_type=ident_type,
                    identifier_value=val,
                    discovery_source=source,
                    confidence=70 if ident_type == "hostname" else 55,
                    observation_count=1,
                    source_evidence_ref=evidence_ref,
                    status="pending",
                    first_seen_at=now,
                    last_seen_at=now,
                )
            )
            discovered += 1

    for evt in db.scalars(
        select(SecurityEvent)
        .where(SecurityEvent.tenant_id == tenant_id)
        .order_by(SecurityEvent.event_timestamp.desc())
        .limit(500)
    ):
        if evt.hostname:
            _upsert_candidate("hostname", evt.hostname, "security_events", evt.event_id)
        if evt.source_ip:
            _upsert_candidate("ip", evt.source_ip, "security_events", evt.event_id)

    for ent in db.scalars(
        select(SecurityEntity)
        .where(SecurityEntity.tenant_id == tenant_id, SecurityEntity.entity_type.in_(("hostname", "ip")))
        .limit(500)
    ):
        _upsert_candidate(ent.entity_type, ent.value, "security_entities", ent.id)

    db.commit()
    return {"candidates_created": discovered, "candidates_updated": updated}


def list_discovery_candidates(
    db: Session, *, tenant_id: str, status_filter: str | None = None
) -> list[AssetDiscoveryCandidate]:
    preds = [AssetDiscoveryCandidate.tenant_id == tenant_id]
    if status_filter and status_filter != "all":
        preds.append(AssetDiscoveryCandidate.status == status_filter)
    return list(
        db.scalars(
            select(AssetDiscoveryCandidate)
            .where(*preds)
            .order_by(AssetDiscoveryCandidate.last_seen_at.desc())
            .limit(100)
        )
    )


def review_discovery_candidate(
    db: Session,
    *,
    tenant_id: str,
    candidate_id: str,
    decision: str,
    reviewer_email: str,
) -> dict[str, object] | None:
    if decision not in ("approve", "reject"):
        raise ValueError("decision must be 'approve' or 'reject'.")
    cand = db.scalar(
        select(AssetDiscoveryCandidate).where(
            AssetDiscoveryCandidate.tenant_id == tenant_id,
            AssetDiscoveryCandidate.id == candidate_id,
        )
    )
    if not cand:
        return None
    now = _utcnow()
    cand.reviewed_by_email = reviewer_email
    cand.reviewed_at = now
    if decision == "reject":
        cand.status = "rejected"
        db.commit()
        return {"candidate_id": cand.id, "status": cand.status, "asset_id": None}

    # Approve -> create unverified/reconciled managed asset (do not assume IP uniquely identifies forever)
    asset = create_asset(
        db,
        tenant_id=tenant_id,
        name=cand.identifier_value,
        asset_type="server" if cand.identifier_type == "hostname" else "other",
        hostname=cand.identifier_value if cand.identifier_type == "hostname" else None,
        ip_address=cand.identifier_value if cand.identifier_type == "ip" else None,
        criticality="medium",
        discovery_source=cand.discovery_source,
        is_verified=False,
        description=f"Reconciled from passive discovery candidate ({cand.source_evidence_ref or 'telemetry'}).",
    )
    cand.status = "approved"
    cand.reconciled_asset_id = asset.id
    db.add(
        AssetObservation(
            tenant_id=tenant_id,
            asset_id=asset.id,
            source_type=cand.discovery_source,
            source_id=cand.source_evidence_ref or cand.id,
            observed_hostname=asset.hostname,
            observed_ip=asset.ip_address,
            observed_at=now,
        )
    )
    db.commit()
    return {"candidate_id": cand.id, "status": cand.status, "asset_id": asset.id}
