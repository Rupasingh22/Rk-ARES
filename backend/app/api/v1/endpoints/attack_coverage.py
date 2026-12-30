"""Phase 8 MITRE ATT&CK Coverage endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.session import get_db
from app.services.attack_coverage import (
    get_attack_catalog,
    get_attack_coverage,
    upsert_technique_mapping,
)

router = APIRouter(prefix="/attack-coverage", tags=["attack-coverage"])


class MappingRequest(BaseModel):
    entity_type: str = Field(min_length=1, max_length=32)
    entity_id: str = Field(min_length=1, max_length=64)
    technique_id: str = Field(min_length=2, max_length=32)


@router.get("")
def attack_coverage(
    ctx: AuthContext = Depends(require_permission("attack_coverage:read")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    return get_attack_coverage(db, tenant_id=ctx.tenant.id)


@router.get("/catalog")
def attack_catalog(
    ctx: AuthContext = Depends(require_permission("attack_coverage:read")),
) -> dict[str, object]:
    return get_attack_catalog()


@router.post("/mappings", status_code=status.HTTP_201_CREATED)
def create_attack_mapping(
    body: MappingRequest,
    ctx: AuthContext = Depends(require_permission("rules:write")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        m = upsert_technique_mapping(
            db,
            tenant_id=ctx.tenant.id,
            entity_type=body.entity_type,
            entity_id=body.entity_id,
            technique_id=body.technique_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {
        "id": m.id,
        "entity_type": m.entity_type,
        "entity_id": m.entity_id,
        "tactic_id": m.tactic_id,
        "technique_id": m.technique_id,
        "sub_technique_id": m.sub_technique_id,
    }
