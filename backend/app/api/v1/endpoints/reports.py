"""Phase 8 SOC Reporting Center endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.models import GeneratedReport
from app.db.session import get_db
from app.services.audit import record_audit_event
from app.services.reports import (
    REPORT_TYPES,
    export_report_csv,
    generate_report,
    get_report,
    list_reports,
)

router = APIRouter(prefix="/reports", tags=["reports"])


class GenerateReportRequest(BaseModel):
    report_type: str = Field(min_length=1, max_length=48)
    title: str | None = Field(default=None, max_length=200)
    period_start: datetime | None = None
    period_end: datetime | None = None


def _iso(dt: datetime) -> str:
    return (dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).isoformat()


def _serialize_meta(r: GeneratedReport) -> dict[str, object]:
    return {
        "id": r.id,
        "report_code": r.report_code,
        "report_type": r.report_type,
        "title": r.title,
        "period_start": _iso(r.period_start),
        "period_end": _iso(r.period_end),
        "record_count": r.record_count,
        "generated_by_email": r.generated_by_email,
        "created_at": _iso(r.created_at),
    }


@router.get("/types")
def report_types(
    ctx: AuthContext = Depends(require_permission("reports:read")),
) -> list[dict[str, object]]:
    return [
        {"type": key, "label": val["label"], "default_days": val["default_days"]}
        for key, val in REPORT_TYPES.items()
    ]


@router.get("")
def get_reports(
    limit: int = Query(default=50, ge=1, le=200),
    ctx: AuthContext = Depends(require_permission("reports:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    return [_serialize_meta(r) for r in list_reports(db, tenant_id=ctx.tenant.id, limit=limit)]


@router.post("/generate", status_code=status.HTTP_201_CREATED)
def post_generate_report(
    body: GenerateReportRequest,
    ctx: AuthContext = Depends(require_permission("reports:generate")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        report = generate_report(
            db,
            tenant_id=ctx.tenant.id,
            report_type=body.report_type,
            title=body.title,
            period_start=body.period_start,
            period_end=body.period_end,
            actor_user_id=ctx.user.id,
            actor_email=ctx.user.email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    record_audit_event(
        db,
        action="reports.generated",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="generated_report",
        target_id=report.id,
        detail=f"Generated {report.report_type} ({report.report_code})",
    )
    out = _serialize_meta(report)
    out["payload"] = report.payload
    return out


@router.get("/{report_id}")
def get_report_detail(
    report_id: str,
    ctx: AuthContext = Depends(require_permission("reports:read")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    report = get_report(db, tenant_id=ctx.tenant.id, report_id=report_id)
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    out = _serialize_meta(report)
    out["payload"] = report.payload
    return out


@router.get("/{report_id}/export")
def export_report(
    report_id: str,
    ctx: AuthContext = Depends(require_permission("reports:export")),
    db: Session = Depends(get_db),
) -> Response:
    report = get_report(db, tenant_id=ctx.tenant.id, report_id=report_id)
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    csv_text = export_report_csv(report)
    record_audit_event(
        db,
        action="reports.exported_csv",
        outcome="success",
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        target_type="generated_report",
        target_id=report.id,
        detail=f"Exported {report.report_code} as CSV",
    )
    return Response(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{report.report_code}.csv"'},
    )
