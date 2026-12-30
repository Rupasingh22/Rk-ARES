"""Phase 10 Vulnerability Management & Intelligence Provider Abstraction."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import uuid

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.models import (
    AssetVulnerability,
    ManagedAsset,
    Vulnerability,
    VulnerabilityHistory,
)

VULN_STATUSES: frozenset[str] = frozenset(
    {
        "open",
        "triage",
        "in_progress",
        "remediated",
        "verified",
        "accepted_risk",
        "false_positive",
        "reopened",
    }
)
SEVERITIES: frozenset[str] = frozenset({"info", "low", "medium", "high", "critical"})
MAX_IMPORT_ROWS = 250


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _new_vuln_code() -> str:
    return f"VULN-{uuid.uuid4().hex[:8].upper()}"


def get_vuln_intel_provider_status() -> dict[str, object]:
    """Report vulnerability intelligence provider state (disabled by default)."""
    mode = settings.VULN_INTEL_PROVIDER.strip().lower()
    if mode in ("nvd", "cisa_kev"):
        return {
            "provider": mode,
            "configured": True,
            "external_enabled": True,
            "note": "External provider configured. Outbound calls must adhere to approved destinations and SSRF guards.",
        }
    if mode == "local":
        return {
            "provider": "local",
            "configured": True,
            "external_enabled": False,
            "note": "Using local validated dataset only. External NVD/CISA feeds disabled.",
        }
    return {
        "provider": "none",
        "configured": False,
        "external_enabled": False,
        "note": "Vulnerability intelligence provider is unconfigured. CVEs, CVSS scores, and exploitation flags come only from explicit analyst input or authorized imports.",
    }


def list_vulnerabilities(
    db: Session,
    *,
    tenant_id: str,
    status: str | None = None,
    severity: str | None = None,
    search: str | None = None,
    page: int = 1,
    page_size: int = 25,
) -> tuple[list[Vulnerability], int]:
    preds = [Vulnerability.tenant_id == tenant_id]
    if status and status != "all":
        preds.append(Vulnerability.status == status)
    if severity and severity != "all":
        preds.append(Vulnerability.severity == severity)
    if search and search.strip():
        escaped = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pat = f"%{escaped}%"
        preds.append(
            or_(
                Vulnerability.title.ilike(pat, escape="\\"),
                Vulnerability.vuln_code.ilike(pat, escape="\\"),
                Vulnerability.cve_id.ilike(pat, escape="\\"),
            )
        )
    safe_page = max(1, page)
    safe_size = min(max(1, page_size), 100)
    total = int(db.scalar(select(func.count(Vulnerability.id)).where(*preds)) or 0)
    items = list(
        db.scalars(
            select(Vulnerability)
            .where(*preds)
            .order_by(Vulnerability.created_at.desc())
            .offset((safe_page - 1) * safe_size)
            .limit(safe_size)
        )
    )
    return items, total


def create_vulnerability(
    db: Session,
    *,
    tenant_id: str,
    title: str,
    severity: str = "medium",
    cve_id: str | None = None,
    cvss_score: str | None = None,
    cvss_version: str | None = None,
    cwe_id: str | None = None,
    description: str = "",
    known_exploited: bool = False,
    exploitation_source: str | None = None,
    detection_source: str = "manual",
    remediation_guidance: str = "",
    assigned_to_email: str | None = None,
    due_date: datetime | None = None,
    asset_ids: list[str] | None = None,
    actor_email: str | None = None,
) -> tuple[Vulnerability, bool]:
    """Create vulnerability with CVE+title deduplication. Returns (vuln, created)."""
    clean_sev = severity.strip().lower()
    if clean_sev not in SEVERITIES:
        raise ValueError(f"Unsupported severity '{severity}'.")
    clean_cve = cve_id.strip().upper()[:40] if cve_id and cve_id.strip() else None

    if clean_cve:
        dup = db.scalar(
            select(Vulnerability).where(
                Vulnerability.tenant_id == tenant_id,
                Vulnerability.cve_id == clean_cve,
            )
        )
        if dup:
            dup.last_detected_at = _utcnow()
            db.commit()
            return dup, False

    now = _utcnow()
    vuln = Vulnerability(
        tenant_id=tenant_id,
        vuln_code=_new_vuln_code(),
        cve_id=clean_cve,
        title=title.strip()[:240],
        description=description.strip()[:4000],
        severity=clean_sev,
        cvss_score=cvss_score.strip()[:12] if cvss_score else None,
        cvss_version=cvss_version.strip()[:16] if cvss_version else None,
        cwe_id=cwe_id.strip()[:32] if cwe_id else None,
        known_exploited=bool(known_exploited),
        exploitation_source=exploitation_source.strip()[:80] if exploitation_source else None,
        detection_source=detection_source.strip()[:80] or "manual",
        remediation_guidance=remediation_guidance.strip()[:4000],
        assigned_to_email=assigned_to_email.strip()[:255] if assigned_to_email else None,
        status="open",
        due_date=due_date,
        evidence_refs=[],
        analyst_notes=[],
        first_detected_at=now,
        last_detected_at=now,
        created_at=now,
        updated_at=now,
    )
    db.add(vuln)
    db.flush()

    for aid in (asset_ids or [])[:50]:
        asset = db.scalar(
            select(ManagedAsset).where(
                ManagedAsset.tenant_id == tenant_id,
                or_(ManagedAsset.id == aid, ManagedAsset.asset_ref == aid),
            )
        )
        if asset:
            db.add(AssetVulnerability(tenant_id=tenant_id, asset_id=asset.id, vulnerability_id=vuln.id))

    db.add(
        VulnerabilityHistory(
            tenant_id=tenant_id,
            vulnerability_id=vuln.id,
            actor_email=actor_email,
            action="created",
            from_status=None,
            to_status="open",
            detail=f"Registered via {vuln.detection_source}",
            created_at=now,
        )
    )
    db.commit()
    db.refresh(vuln)
    return vuln, True


def get_vulnerability_detail(db: Session, *, tenant_id: str, ref_or_id: str) -> dict[str, object] | None:
    vuln = db.scalar(
        select(Vulnerability).where(
            Vulnerability.tenant_id == tenant_id,
            or_(Vulnerability.id == ref_or_id, Vulnerability.vuln_code == ref_or_id),
        )
    )
    if not vuln:
        return None
    asset_ids = list(
        db.scalars(
            select(AssetVulnerability.asset_id).where(
                AssetVulnerability.tenant_id == tenant_id,
                AssetVulnerability.vulnerability_id == vuln.id,
            )
        )
    )
    assets = (
        list(
            db.scalars(
                select(ManagedAsset).where(
                    ManagedAsset.tenant_id == tenant_id,
                    ManagedAsset.id.in_(asset_ids),
                )
            )
        )
        if asset_ids
        else []
    )
    history = list(
        db.scalars(
            select(VulnerabilityHistory)
            .where(
                VulnerabilityHistory.tenant_id == tenant_id,
                VulnerabilityHistory.vulnerability_id == vuln.id,
            )
            .order_by(VulnerabilityHistory.created_at.desc())
        )
    )
    return {"vulnerability": vuln, "assets": assets, "history": history}


def update_vulnerability_status(
    db: Session,
    *,
    tenant_id: str,
    ref_or_id: str,
    new_status: str,
    actor_email: str,
    detail: str = "",
) -> Vulnerability | None:
    clean = new_status.strip().lower()
    if clean not in VULN_STATUSES:
        raise ValueError(f"Invalid vulnerability status '{new_status}'.")
    vuln = db.scalar(
        select(Vulnerability).where(
            Vulnerability.tenant_id == tenant_id,
            or_(Vulnerability.id == ref_or_id, Vulnerability.vuln_code == ref_or_id),
        )
    )
    if not vuln:
        return None
    old = vuln.status
    vuln.status = clean
    vuln.updated_at = _utcnow()
    db.add(
        VulnerabilityHistory(
            tenant_id=tenant_id,
            vulnerability_id=vuln.id,
            actor_email=actor_email,
            action="status_changed",
            from_status=old,
            to_status=clean,
            detail=detail.strip()[:255],
            created_at=_utcnow(),
        )
    )
    db.commit()
    db.refresh(vuln)
    return vuln


def import_vulnerabilities_csv(
    db: Session, *, tenant_id: str, csv_text: str, actor_email: str
) -> dict[str, object]:
    reader = csv.DictReader(io.StringIO(csv_text))
    rows = list(reader)
    if len(rows) > MAX_IMPORT_ROWS:
        raise ValueError(f"CSV import exceeds maximum of {MAX_IMPORT_ROWS} rows.")
    created = 0
    deduped = 0
    errors: list[dict[str, object]] = []
    for idx, row in enumerate(rows, start=2):
        title = (row.get("title") or "").strip()
        sev = (row.get("severity") or "medium").strip().lower()
        if not title:
            errors.append({"row": idx, "error": "Missing required 'title'."})
            continue
        if sev not in SEVERITIES:
            errors.append({"row": idx, "error": f"Invalid severity '{sev}'."})
            continue
        _v, was_created = create_vulnerability(
            db,
            tenant_id=tenant_id,
            title=title,
            severity=sev,
            cve_id=row.get("cve_id") or None,
            cvss_score=row.get("cvss_score") or None,
            cvss_version=row.get("cvss_version") or None,
            cwe_id=row.get("cwe_id") or None,
            description=row.get("description") or "",
            detection_source="csv_import",
            actor_email=actor_email,
        )
        if was_created:
            created += 1
        else:
            deduped += 1
    return {"total_rows": len(rows), "created_count": created, "duplicate_count": deduped, "errors": errors[:50]}
