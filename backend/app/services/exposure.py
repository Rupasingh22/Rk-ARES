"""Phase 10 Deterministic Explainable Exposure Scoring Engine (0-100)."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    AssetVulnerability,
    ExposureScore,
    ExposureScoreHistory,
    ManagedAsset,
    SecurityAlert,
    ThreatIndicator,
    Vulnerability,
)

CRIT_POINTS = {"low": 5, "medium": 12, "high": 20, "critical": 28}
SEV_POINTS = {"info": 2, "low": 6, "medium": 12, "high": 20, "critical": 28}


def _exposure_level(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def calculate_asset_exposure(db: Session, *, tenant_id: str, asset_id: str) -> ExposureScore | None:
    """Compute a deterministic exposure score (0-100) distinguishing missing data from low risk."""
    asset = db.scalar(
        select(ManagedAsset).where(
            ManagedAsset.tenant_id == tenant_id,
            or_(ManagedAsset.id == asset_id, ManagedAsset.asset_ref == asset_id),
        )
    )
    if not asset:
        return None

    factors: list[dict[str, object]] = []
    missing_notes: list[str] = []
    score = 0

    # 1. Asset criticality
    cp = CRIT_POINTS.get(asset.criticality, 10)
    score += cp
    factors.append({"factor": "asset_criticality", "value": asset.criticality, "points": cp, "type": "observed"})

    # 2. External exposure
    if asset.external_exposure:
        score += 18
        factors.append({"factor": "external_exposure", "value": True, "points": 18, "type": "observed"})
    else:
        missing_notes.append("External exposure is false/unconfirmed; verify network perimeter status.")

    # 3. Linked unresolved vulnerabilities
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
                    Vulnerability.status.notin_(("verified", "false_positive")),
                )
            )
        )
        if vuln_ids
        else []
    )
    if not vulns:
        missing_notes.append("No unresolved vulnerability records linked (missing scan data != zero risk).")
    else:
        max_sev_pts = max(SEV_POINTS.get(v.severity, 6) for v in vulns)
        score += max_sev_pts
        factors.append({"factor": "highest_vuln_severity", "value": len(vulns), "points": max_sev_pts, "type": "observed"})
        if any(v.known_exploited for v in vulns):
            score += 16
            factors.append({"factor": "known_exploited_vuln", "value": True, "points": 16, "type": "observed"})

    # 4. Related security alerts
    match_clauses = []
    if asset.hostname:
        match_clauses.append(SecurityAlert.hostname == asset.hostname)
    if asset.ip_address:
        match_clauses.append(SecurityAlert.source_ip == asset.ip_address)
    alert_count = (
        int(
            db.scalar(
                select(func.count(SecurityAlert.id)).where(
                    SecurityAlert.tenant_id == tenant_id,
                    or_(*match_clauses),
                )
            )
            or 0
        )
        if match_clauses
        else 0
    )
    if alert_count > 0:
        ap = min(15, alert_count * 5)
        score += ap
        factors.append({"factor": "related_alerts", "value": alert_count, "points": ap, "type": "observed"})

    # 5. Threat indicator matches
    if asset.ip_address:
        ti_cnt = int(
            db.scalar(
                select(func.count(ThreatIndicator.id)).where(
                    ThreatIndicator.tenant_id == tenant_id,
                    ThreatIndicator.value == asset.ip_address,
                    ThreatIndicator.is_active.is_(True),
                )
            )
            or 0
        )
        if ti_cnt > 0:
            score += 10
            factors.append({"factor": "threat_intel_match", "value": ti_cnt, "points": 10, "type": "observed"})

    final_score = max(0, min(100, score))
    level = _exposure_level(final_score)
    now = datetime.now(timezone.utc)

    existing = db.scalar(
        select(ExposureScore).where(
            ExposureScore.tenant_id == tenant_id,
            ExposureScore.asset_id == asset.id,
        )
    )
    if existing:
        existing.score = final_score
        existing.exposure_level = level
        existing.factors = factors
        existing.missing_data_notes = missing_notes
        existing.calculated_at = now
        row = existing
    else:
        row = ExposureScore(
            tenant_id=tenant_id,
            asset_id=asset.id,
            score=final_score,
            exposure_level=level,
            factors=factors,
            missing_data_notes=missing_notes,
            calculated_at=now,
        )
        db.add(row)

    db.add(
        ExposureScoreHistory(
            tenant_id=tenant_id,
            asset_id=asset.id,
            score=final_score,
            exposure_level=level,
            factors=factors,
            calculated_at=now,
        )
    )
    db.commit()
    db.refresh(row)
    return row


def recalculate_all_exposure(db: Session, *, tenant_id: str, limit: int = 200) -> dict[str, int]:
    assets = list(
        db.scalars(
            select(ManagedAsset)
            .where(ManagedAsset.tenant_id == tenant_id, ManagedAsset.status == "active")
            .limit(min(max(1, limit), 500))
        )
    )
    for a in assets:
        calculate_asset_exposure(db, tenant_id=tenant_id, asset_id=a.id)
    return {"assets_scored": len(assets)}
