"""Phase 8 SOC Command Center & Real-Time Activity Stream endpoints."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.session import get_db
from app.services.realtime import (
    HEARTBEAT_INTERVAL_SECONDS,
    format_sse_message,
    soc_broker,
)
from app.services.soc_analytics import get_soc_summary

router = APIRouter(prefix="/soc", tags=["soc"])


@router.get("/summary")
def soc_summary(
    time_range: str = Query(default="7d", alias="range"),
    start: datetime | None = Query(default=None),
    end: datetime | None = Query(default=None),
    ctx: AuthContext = Depends(require_permission("soc:read")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Return real database-backed SOC Command Center KPIs, charts, and activity."""
    return get_soc_summary(
        db,
        tenant_id=ctx.tenant.id,
        time_range=time_range,
        start=start,
        end=end,
    )


@router.get("/stream")
async def soc_event_stream(
    request: Request,
    ctx: AuthContext = Depends(require_permission("soc:read")),
) -> StreamingResponse:
    """Authenticated, tenant-isolated local-compatible Server-Sent Events stream.

    Uses an in-process broker (single-worker deployment). Emits periodic
    heartbeats and strictly enforces per-tenant and per-user connection limits.
    """
    loop = asyncio.get_running_loop()
    sub = soc_broker.subscribe(
        tenant_id=ctx.tenant.id,
        user_id=ctx.user.id,
        loop=loop,
    )
    if sub is None:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many active real-time connections",
        )

    async def event_generator() -> AsyncIterator[str]:
        try:
            yield format_sse_message(
                "connected",
                {
                    "mode": "local_sse",
                    "tenant_id": ctx.tenant.id,
                    "heartbeat_seconds": HEARTBEAT_INTERVAL_SECONDS,
                },
            )
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(
                        sub.queue.get(), timeout=HEARTBEAT_INTERVAL_SECONDS
                    )
                    yield format_sse_message(
                        str(msg.get("type", "event")),
                        msg,
                        event_id=str(msg.get("id", "")),
                    )
                except asyncio.TimeoutError:
                    yield format_sse_message(
                        "heartbeat",
                        {"status": "ok", "ts": datetime.utcnow().isoformat() + "Z"},
                    )
        finally:
            soc_broker.unsubscribe(sub)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/realtime-status")
def realtime_status(
    ctx: AuthContext = Depends(require_permission("soc:read")),
) -> dict[str, object]:
    """Report real-time delivery architecture and tenant connection count."""
    return {
        "mode": "local_sse",
        "distributed": False,
        "note": "Single-process in-memory SSE broker. Configure a distributed pub/sub broker for multi-worker deployments.",
        "active_tenant_connections": soc_broker.active_connections(ctx.tenant.id),
        "heartbeat_seconds": HEARTBEAT_INTERVAL_SECONDS,
    }
