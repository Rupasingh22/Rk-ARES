"""Local-compatible, tenant-isolated Server-Sent Events (SSE) broker.

NOTE: This implementation is designed for single-process deployments without an
external message broker (e.g. Redis Pub/Sub). For multi-worker or distributed
production deployments, replace the in-memory subscriber registry with a
distributed pub/sub backend.
"""

from __future__ import annotations

import asyncio
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import threading
import uuid

MAX_CONNECTIONS_PER_TENANT = 50
MAX_CONNECTIONS_PER_USER = 5
QUEUE_MAX_SIZE = 100
HEARTBEAT_INTERVAL_SECONDS = 20

ALLOWED_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "alert.created",
        "alert.updated",
        "incident.created",
        "incident.updated",
        "approval.requested",
        "approval.decided",
        "soar.execution_updated",
        "risk.high_detected",
        "ai.analysis_completed",
        "heartbeat",
    }
)

SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "password_hash",
        "token",
        "access_token",
        "refresh_token",
        "jwt",
        "secret",
        "api_key",
        "csrf_token",
        "csrf_token_hash",
        "authorization",
        "cookie",
        "set-cookie",
    }
)


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sanitize_payload(data: dict[str, object]) -> dict[str, object]:
    """Strip any keys that could carry credentials or sensitive secrets."""
    cleaned: dict[str, object] = {}
    for key, value in data.items():
        if key.lower() in SENSITIVE_KEYS:
            continue
        if isinstance(value, dict):
            cleaned[key] = _sanitize_payload(value)
        elif isinstance(value, list):
            cleaned[key] = [
                _sanitize_payload(item) if isinstance(item, dict) else str(item)[:300]
                for item in value[:25]
            ]
        elif value is None or isinstance(value, (bool, int, float)):
            cleaned[key] = value
        else:
            cleaned[key] = str(value)[:500]
    return cleaned


@dataclass
class _Subscriber:
    sub_id: str
    tenant_id: str
    user_id: str
    queue: asyncio.Queue[dict[str, object]]
    loop: asyncio.AbstractEventLoop
    created_at: str = field(default_factory=_utcnow_iso)


class SocEventBroker:
    """Thread-safe, tenant-scoped in-memory SSE event broker."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_tenant: dict[str, dict[str, _Subscriber]] = defaultdict(dict)

    def subscribe(
        self, *, tenant_id: str, user_id: str, loop: asyncio.AbstractEventLoop
    ) -> _Subscriber | None:
        """Register a subscriber, enforcing per-tenant and per-user limits."""
        with self._lock:
            tenant_subs = self._by_tenant[tenant_id]
            if len(tenant_subs) >= MAX_CONNECTIONS_PER_TENANT:
                return None
            user_count = sum(1 for s in tenant_subs.values() if s.user_id == user_id)
            if user_count >= MAX_CONNECTIONS_PER_USER:
                return None
            sub_id = str(uuid.uuid4())
            sub = _Subscriber(
                sub_id=sub_id,
                tenant_id=tenant_id,
                user_id=user_id,
                queue=asyncio.Queue(maxsize=QUEUE_MAX_SIZE),
                loop=loop,
            )
            tenant_subs[sub_id] = sub
            return sub

    def unsubscribe(self, sub: _Subscriber) -> None:
        with self._lock:
            tenant_subs = self._by_tenant.get(sub.tenant_id)
            if tenant_subs and sub.sub_id in tenant_subs:
                del tenant_subs[sub.sub_id]
                if not tenant_subs:
                    del self._by_tenant[sub.tenant_id]

    def publish(
        self,
        *,
        tenant_id: str,
        event_type: str,
        data: dict[str, object],
        severity: str | None = None,
    ) -> int:
        """Publish a sanitized event strictly to subscribers of ``tenant_id``."""
        if event_type not in ALLOWED_EVENT_TYPES:
            return 0
        envelope: dict[str, object] = {
            "id": str(uuid.uuid4()),
            "type": event_type,
            "tenant_id": tenant_id,
            "timestamp": _utcnow_iso(),
            "severity": severity,
            "data": _sanitize_payload(data),
        }
        with self._lock:
            subs = list(self._by_tenant.get(tenant_id, {}).values())

        delivered = 0
        for sub in subs:
            try:
                def _enqueue(q: asyncio.Queue[dict[str, object]] = sub.queue, msg: dict[str, object] = envelope) -> None:
                    if q.full():
                        try:
                            q.get_nowait()
                        except asyncio.QueueEmpty:
                            pass
                    try:
                        q.put_nowait(msg)
                    except asyncio.QueueFull:
                        pass

                sub.loop.call_soon_threadsafe(_enqueue)
                delivered += 1
            except RuntimeError:
                continue
        return delivered

    def active_connections(self, tenant_id: str | None = None) -> int:
        with self._lock:
            if tenant_id is not None:
                return len(self._by_tenant.get(tenant_id, {}))
            return sum(len(v) for v in self._by_tenant.values())


soc_broker = SocEventBroker()


def format_sse_message(event_type: str, data: dict[str, object], event_id: str | None = None) -> str:
    """Serialize an SSE frame safely."""
    lines: list[str] = []
    if event_id:
        lines.append(f"id: {event_id}")
    lines.append(f"event: {event_type}")
    lines.append(f"data: {json.dumps(data, default=str)}")
    return "\n".join(lines) + "\n\n"
