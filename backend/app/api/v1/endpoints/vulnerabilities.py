"""Phase 10 Vulnerability Management & Exposure endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.models import ExposureScore, ManagedAsset, Vulnerability
from app.db.session import get_db
from app.services.exposure import calculate_asset_exposure, recalculate_all_exposure
from app.services.vulnerabilities import (
    create_vulnerability,
    get_vuln_intel_provider_status,
    get_vulnerability_detail,
    import_vulnerabilities_csv,
    list_vulnerabilities,
    update_vulnerability_status,
)

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])
exposure_router = APIRouter(prefix="/exposure", tags=["exposure"])


class CreateVulnRequest(BaseModel):
    title: str = Field(min_length=2, max_length=240)
    severity: str = Field(default="medium", max_length=24)
    cve_id: str | None = Field(default=None, max_length=40)
    cvss_score: str | None = Field(default=None, max_length=12)
    cvss_version: str | None = Field(default=None, max_length=16)
    cwe_id: str | None = Field(default=None, max_length=32)
    description: str = Field(default="", max_length=4000)
    known_exploited: bool = False
    exploitation_source: str | None = None
    remediation_guidance: str = Field(default="", max_length=4000)
    asset_ids: list[str] = Field(default_factory=list, max_length=50)


class StatusUpdateRequest(BaseModel):
    status: str = Field(min_length=1, max_length=32)
    detail: str = Field(default="", max_length=255)


class ImportVulnCsvRequest(BaseModel):
    csv_text: str = Field(min_length=1, max_length=200000)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return (dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).isoformat()


def _ser_vuln(v: Vulnerability) -> dict[str, object]:
    return {
        "id": v.id,
        "vuln_code": v.vuln_code,
        "cve_id": v.cve_id,
        "title": v.title,
        "description": v.description,
        "severity": v.severity,
        "cvss_score": v.cvss_score,
        "cvss_version": v.cvss_version,
        "cwe_id": v.cwe_id,
        "known_exploited": v.known_exploited,
        "exploitation_source": v.exploitation_source,
        "detection_source": v.detection_source,
        "remediation_guidance": v.remediation_guidance,
        "assigned_to_email": v.assigned_to_email,
        "status": v.status,
        "first_detected_at": _iso(v.first_detected_at),
        "last_detected_at": _iso(v.last_detected_at),
    }


@router.get("/provider-status")
def vuln_provider_status(
    ctx: AuthContext = Depends(require_permission("vulnerabilities:read")),
) -> dict[str, object]:
    return get_vuln_intel_provider_status()


@router.get("")
def get_vulns(
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    search: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    ctx: AuthContext = Depends(require_permission("vulnerabilities:read")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    items, total = list_vulnerabilities(
        db, tenant_id=ctx.tenant.id, status=status_filter, severity=severity,
        search=search, page=page, page_size=page_size,
    )
    return {"items": [_ser_vuln(v) for v in items], "total": total, "page": page, "page_size": page_size}


@router.post("", status_code=status.HTTP_201_CREATED)
def post_vuln(
    body: CreateVulnRequest,
    ctx: AuthContext = Depends(require_permission("vulnerabilities:write")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        vuln, created = create_vulnerability(
            db, tenant_id=ctx.tenant.id, actor_email=ctx.user.email, **body.model_dump()
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    out = _ser_vuln(vuln)
    out["created"] = created
    return out


@router.post("/import")
def post_import_vulns(
    body: ImportVulnCsvRequest,
    ctx: AuthContext = Depends(require_permission("vulnerabilities:import")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        return import_vulnerabilities_csv(db, tenant_id=ctx.tenant.id, csv_text=body.csv_text, actor_email=ctx.user.email)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/{vuln_ref}")
def vuln_detail(
    vuln_ref: str,
    ctx: AuthContext = Depends(require_permission("vulnerabilities:read")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    detail = get_vulnerability_detail(db, tenant_id=ctx.tenant.id, ref_or_id=vuln_ref)
    if not detail:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found")
    return {
        "vulnerability": _ser_vuln(detail["vulnerability"]),  # type: ignore[arg-type]
        "assets": [
            {"id": a.id, "asset_ref": a.asset_ref, "name": a.name, "criticality": a.criticality}
            for a in detail["assets"]  # type: ignore[attr-defined]
        ],
        "history": [
            {"id": h.id, "actor_email": h.actor_email, "action": h.action, "from_status": h.from_status, "to_status": h.to_status, "detail": h.detail, "created_at": _iso(h.created_at)}
            for h in detail["history"]  # type: ignore[attr-defined]
        ],
    }


@router.post("/{vuln_ref}/status")
def post_vuln_status(
    vuln_ref: str,
    body: StatusUpdateRequest,
    ctx: AuthContext = Depends(require_permission("vulnerabilities:write")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        vuln = update_vulnerability_status(
            db, tenant_id=ctx.tenant.id, ref_or_id=vuln_ref,
            new_status=body.status, actor_email=ctx.user.email, detail=body.detail,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    if not vuln:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found")
    return _ser_vuln(vuln)


# --- Exposure ---
@exposure_router.get("")
def list_exposure_scores(
    ctx: AuthContext = Depends(require_permission("exposure:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    rows = list(
        db.execute(
            select(ExposureScore, ManagedAsset.asset_ref, ManagedAsset.name, ManagedAsset.criticality)
            .join(ManagedAsset, ManagedAsset.id == ExposureScore.asset_id)
            .where(ExposureScore.tenant_id == ctx.tenant.id)
            .order_by(ExposureScore.score.desc())
            .limit(100)
        )
    )
    return [
        {
            "asset_id": es.asset_id,
            "asset_ref": ref,
            "asset_name": name,
            "criticality": crit,
            "score": es.score,
            "exposure_level": es.exposure_level,
            "factors": es.factors,
            "missing_data_notes": es.missing_data_notes,
            "calculated_at": _iso(es.calculated_at),
        }
        for es, ref, name, crit in rows
    ]


@exposure_router.post("/recalculate")
def post_recalculate_all(
    ctx: AuthContext = Depends(require_permission("exposure:recalculate")),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    return recalculate_all_exposure(db, tenant_id=ctx.tenant.id)


@exposure_router.post("/recalculate/{asset_ref}")
def post_recalculate_one(
    asset_ref: str,
    ctx: AuthContext = Depends(require_permission("exposure:recalculate")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    es = calculate_asset_exposure(db, tenant_id=ctx.tenant.id, asset_id=asset_ref)
    if not es:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    return {
        "asset_id": es.asset_id,
        "score": es.score,
        "exposure_level": es.exposure_level,
        "factors": es.factors,
        "missing_data_notes": es.missing_data_notes,
    }
