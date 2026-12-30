"""Phase 9 AI Quality & Evaluation endpoints."""

from __future__ import annotations

from datetime import timezone

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.session import get_db
from app.services.ai_quality import get_ai_quality_metrics, run_synthetic_evaluation

router = APIRouter(prefix="/ai-quality", tags=["ai-quality"])


@router.get("")
def ai_quality_overview(
    ctx: AuthContext = Depends(require_permission("ai_quality:read")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    return get_ai_quality_metrics(db, tenant_id=ctx.tenant.id)


@router.post("/evaluate", status_code=status.HTTP_201_CREATED)
def trigger_evaluation(
    ctx: AuthContext = Depends(require_permission("ai_quality:manage")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    run = run_synthetic_evaluation(
        db,
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
    )
    return {
        "id": run.id,
        "dataset_name": run.dataset_name,
        "total_cases": run.total_cases,
        "passed_cases": run.passed_cases,
        "metrics": run.metrics,
        "case_results": run.case_results,
        "created_at": (
            run.created_at.astimezone(timezone.utc) if run.created_at.tzinfo else run.created_at.replace(tzinfo=timezone.utc)
        ).isoformat(),
    }
