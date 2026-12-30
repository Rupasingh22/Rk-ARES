"""Phase 10 Asset Inventory & Passive Discovery endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.models import ManagedAsset
from app.db.session import get_db
from app.services.assets import (
    create_asset,
    get_asset_detail,
    import_assets_csv,
    list_assets,
    list_discovery_candidates,
    review_discovery_candidate,
    run_passive_discovery,
    update_asset,
)
from app.services.audit import record_audit_event

router = APIRouter(prefix="/assets", tags=["assets"])
discovery_router = APIRouter(prefix="/discovery", tags=["discovery"])


class CreateAssetRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    asset_type: str = Field(default="server", max_length=40)
    asset_ref: str | None = Field(default=None, max_length=80)
    hostname: str | None = Field(default=None, max_length=160)
    ip_address: str | None = Field(default=None, max_length=64)
    environment: str = Field(default="production", max_length=40)
    business_owner: str | None = Field(default=None, max_length=160)
    department: str | None = Field(default=None, max_length=120)
    criticality: str = Field(default="medium", max_length=24)
    operating_system: str | None = Field(default=None, max_length=120)
    data_sensitivity: str = Field(default="internal", max_length=32)
    external_exposure: bool = False
    tags: list[str] = Field(default_factory=list, max_length=20)
    description: str = Field(default="", max_length=2000)


class UpdateAssetRequest(BaseModel):
    name: str | None = None
    asset_type: str | None = None
    hostname: str | None = None
    ip_address: str | None = None
    environment: str | None = None
    business_owner: str | None = None
    department: str | None = None
    criticality: str | None = None
    status: str | None = None
    operating_system: str | None = None
    external_exposure: bool | None = None
    is_verified: bool | None = None
    tags: list[str] | None = None
    description: str | None = None


class ImportCsvRequest(BaseModel):
    csv_text: str = Field(min_length=1, max_length=200000)
    dry_run: bool = False


class ReviewCandidateRequest(BaseModel):
    decision: str = Field(min_length=1, max_length=16)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return (dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).isoformat()


def _ser_asset(a: ManagedAsset) -> dict[str, object]:
    return {
        "id": a.id,
        "asset_ref": a.asset_ref,
        "name": a.name,
        "asset_type": a.asset_type,
        "hostname": a.hostname,
        "ip_address": a.ip_address,
        "environment": a.environment,
        "business_owner": a.business_owner,
        "department": a.department,
        "criticality": a.criticality,
        "status": a.status,
        "operating_system": a.operating_system,
        "data_sensitivity": a.data_sensitivity,
        "external_exposure": a.external_exposure,
        "discovery_source": a.discovery_source,
        "is_verified": a.is_verified,
        "tags": a.tags,
        "description": a.description,
        "first_seen_at": _iso(a.first_seen_at),
        "last_seen_at": _iso(a.last_seen_at),
        "updated_at": _iso(a.updated_at),
    }


@router.get("")
def get_assets(
    asset_type: str | None = Query(default=None),
    criticality: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    search: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    ctx: AuthContext = Depends(require_permission("assets:read")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    items, total = list_assets(
        db,
        tenant_id=ctx.tenant.id,
        asset_type=asset_type,
        criticality=criticality,
        status=status_filter,
        search=search,
        page=page,
        page_size=page_size,
    )
    return {"items": [_ser_asset(a) for a in items], "total": total, "page": page, "page_size": page_size}


@router.post("", status_code=status.HTTP_201_CREATED)
def post_asset(
    body: CreateAssetRequest,
    ctx: AuthContext = Depends(require_permission("assets:write")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        asset = create_asset(db, tenant_id=ctx.tenant.id, **body.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    record_audit_event(
        db, action="asset.created", outcome="success", tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id, actor_email=ctx.user.email,
        target_type="managed_asset", target_id=asset.id, detail=f"Created asset {asset.asset_ref}",
    )
    return _ser_asset(asset)


@router.post("/import")
def post_import_assets(
    body: ImportCsvRequest,
    ctx: AuthContext = Depends(require_permission("assets:import")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        return import_assets_csv(db, tenant_id=ctx.tenant.id, csv_text=body.csv_text, dry_run=body.dry_run)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/{asset_ref}")
def asset_detail(
    asset_ref: str,
    ctx: AuthContext = Depends(require_permission("assets:read")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    detail = get_asset_detail(db, tenant_id=ctx.tenant.id, asset_ref_or_id=asset_ref)
    if not detail:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    return {
        "asset": _ser_asset(detail["asset"]),  # type: ignore[arg-type]
        "vulnerabilities": [
            {"id": v.id, "vuln_code": v.vuln_code, "cve_id": v.cve_id, "title": v.title, "severity": v.severity, "status": v.status}
            for v in detail["vulnerabilities"]  # type: ignore[attr-defined]
        ],
        "alerts": [
            {"id": a.id, "alert_code": a.alert_code, "title": a.title, "severity": a.severity, "status": a.status}
            for a in detail["alerts"]  # type: ignore[attr-defined]
        ],
        "observations": [
            {"id": o.id, "source_type": o.source_type, "observed_hostname": o.observed_hostname, "observed_ip": o.observed_ip, "observed_at": _iso(o.observed_at)}
            for o in detail["observations"]  # type: ignore[attr-defined]
        ],
    }


@router.put("/{asset_ref}")
def put_asset(
    asset_ref: str,
    body: UpdateAssetRequest,
    ctx: AuthContext = Depends(require_permission("assets:write")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        asset = update_asset(db, tenant_id=ctx.tenant.id, asset_ref_or_id=asset_ref, updates=body.model_dump(exclude_unset=True))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    return _ser_asset(asset)


# --- Passive Discovery ---
@discovery_router.post("/scan-passive")
def passive_discovery(
    ctx: AuthContext = Depends(require_permission("discovery:review")),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    return run_passive_discovery(db, tenant_id=ctx.tenant.id)


@discovery_router.get("/candidates")
def get_candidates(
    status_filter: str | None = Query(default=None, alias="status"),
    ctx: AuthContext = Depends(require_permission("assets:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    return [
        {
            "id": c.id,
            "identifier_type": c.identifier_type,
            "identifier_value": c.identifier_value,
            "discovery_source": c.discovery_source,
            "confidence": c.confidence,
            "observation_count": c.observation_count,
            "status": c.status,
            "reconciled_asset_id": c.reconciled_asset_id,
            "last_seen_at": _iso(c.last_seen_at),
        }
        for c in list_discovery_candidates(db, tenant_id=ctx.tenant.id, status_filter=status_filter)
    ]


@discovery_router.post("/candidates/{candidate_id}/review")
def post_review_candidate(
    candidate_id: str,
    body: ReviewCandidateRequest,
    ctx: AuthContext = Depends(require_permission("discovery:review")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        res = review_discovery_candidate(
            db, tenant_id=ctx.tenant.id, candidate_id=candidate_id,
            decision=body.decision, reviewer_email=ctx.user.email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    if not res:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Candidate not found")
    return res
