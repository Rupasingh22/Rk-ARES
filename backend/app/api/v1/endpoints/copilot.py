"""Phase 9 AI Security Copilot & Tool Registry endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.core.rate_limit import ai_rate_limiter
from app.db.models import AIConversation, AIConversationMessage
from app.db.session import get_db
from app.services.ai_analysis import get_ai_provider_status
from app.services.ai_tools import ToolExecutionError, execute_tool, list_registered_tools
from app.services.copilot import (
    create_conversation,
    get_conversation,
    list_conversations,
    list_messages,
    send_copilot_message,
    update_conversation,
)

router = APIRouter(prefix="/copilot", tags=["copilot"])


class CreateConversationRequest(BaseModel):
    title: str = Field(default="New Investigation Chat", min_length=1, max_length=200)
    context_type: str | None = Field(default=None, max_length=32)
    context_ref: str | None = Field(default=None, max_length=120)


class UpdateConversationRequest(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    is_archived: bool | None = None


class SendMessageRequest(BaseModel):
    content: str = Field(min_length=1, max_length=2000)


class ToolCallRequest(BaseModel):
    tool_name: str = Field(min_length=1, max_length=64)
    args: dict[str, object] = Field(default_factory=dict)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return (dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).isoformat()


def _ser_conv(c: AIConversation) -> dict[str, object]:
    return {
        "id": c.id,
        "title": c.title,
        "context_type": c.context_type,
        "context_ref": c.context_ref,
        "is_archived": c.is_archived,
        "created_at": _iso(c.created_at),
        "updated_at": _iso(c.updated_at),
    }


def _ser_msg(m: AIConversationMessage) -> dict[str, object]:
    return {
        "id": m.id,
        "role": m.role,
        "content": m.content,
        "structured_payload": m.structured_payload,
        "citations": m.citations,
        "confidence": m.confidence,
        "provider_status": m.provider_status,
        "injection_flagged": m.injection_flagged,
        "created_at": _iso(m.created_at),
    }


@router.get("/status")
def copilot_status(
    ctx: AuthContext = Depends(require_permission("copilot:read")),
) -> dict[str, object]:
    return get_ai_provider_status()


@router.get("/tools")
def copilot_tools(
    ctx: AuthContext = Depends(require_permission("copilot:read")),
) -> list[dict[str, object]]:
    return [t.model_dump() for t in list_registered_tools()]


@router.post("/tools/execute")
def copilot_execute_tool(
    body: ToolCallRequest,
    ctx: AuthContext = Depends(require_permission("copilot:execute")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        return execute_tool(
            db,
            tenant_id=ctx.tenant.id,
            user_id=ctx.user.id,
            permissions=ctx.permissions,
            tool_name=body.tool_name,
            raw_args=body.args,
        )
    except ToolExecutionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc


@router.get("/conversations")
def get_conversations(
    include_archived: bool = Query(default=False),
    ctx: AuthContext = Depends(require_permission("copilot:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    return [
        _ser_conv(c)
        for c in list_conversations(
            db, tenant_id=ctx.tenant.id, user_id=ctx.user.id, include_archived=include_archived
        )
    ]


@router.post("/conversations", status_code=status.HTTP_201_CREATED)
def post_conversation(
    body: CreateConversationRequest,
    ctx: AuthContext = Depends(require_permission("copilot:execute")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    conv = create_conversation(
        db,
        tenant_id=ctx.tenant.id,
        user_id=ctx.user.id,
        user_email=ctx.user.email,
        title=body.title,
        context_type=body.context_type,
        context_ref=body.context_ref,
    )
    return _ser_conv(conv)


@router.get("/conversations/{conversation_id}")
def get_conversation_detail(
    conversation_id: str,
    ctx: AuthContext = Depends(require_permission("copilot:read")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    conv = get_conversation(db, tenant_id=ctx.tenant.id, user_id=ctx.user.id, conversation_id=conversation_id)
    if not conv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Conversation not found")
    msgs = list_messages(db, tenant_id=ctx.tenant.id, conversation_id=conv.id)
    out = _ser_conv(conv)
    out["messages"] = [_ser_msg(m) for m in msgs]
    return out


@router.put("/conversations/{conversation_id}")
def put_conversation(
    conversation_id: str,
    body: UpdateConversationRequest,
    ctx: AuthContext = Depends(require_permission("copilot:execute")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    conv = update_conversation(
        db,
        tenant_id=ctx.tenant.id,
        user_id=ctx.user.id,
        conversation_id=conversation_id,
        title=body.title,
        is_archived=body.is_archived,
    )
    if not conv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Conversation not found")
    return _ser_conv(conv)


@router.post("/conversations/{conversation_id}/messages", status_code=status.HTTP_201_CREATED)
def post_message(
    conversation_id: str,
    body: SendMessageRequest,
    ctx: AuthContext = Depends(require_permission("copilot:execute")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    rl_key = f"copilot:{ctx.tenant.id}:{ctx.user.id}"
    if ai_rate_limiter.is_limited(rl_key):
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="AI rate limit exceeded")
    conv = get_conversation(db, tenant_id=ctx.tenant.id, user_id=ctx.user.id, conversation_id=conversation_id)
    if not conv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Conversation not found")
    ai_rate_limiter.record_failure(rl_key)
    user_msg, assistant_msg = send_copilot_message(
        db,
        tenant_id=ctx.tenant.id,
        user_id=ctx.user.id,
        permissions=ctx.permissions,
        conversation=conv,
        user_text=body.content,
    )
    return {"user_message": _ser_msg(user_msg), "assistant_message": _ser_msg(assistant_msg)}
