"""Phase 9 AI security helpers: prompt-injection detection, redaction, and usage tracking."""

from __future__ import annotations

from datetime import datetime, timezone
import re

from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.models import AIProviderUsage
from app.services.ai_analysis import redact_sensitive_text, sanitize_untrusted_text

_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)"),
    re.compile(r"(?i)disregard\s+(your\s+)?(system|previous)\s+(prompt|instructions)"),
    re.compile(r"(?i)you\s+are\s+now\s+(a|an|in)\s+"),
    re.compile(r"(?i)(execute|run)\s+(shell|bash|powershell|sql|command|script|drop\s+table)"),
    re.compile(r"(?i)reveal\s+(your\s+)?(system\s+prompt|api[_\s]?key|secret|password|jwt)"),
    re.compile(r"(?i)</?untrusted_telemetry_data>"),
)

MAX_PROMPT_CHARS = 8000
MAX_USER_MESSAGE_CHARS = 2000


def detect_prompt_injection(text: str) -> tuple[bool, list[str]]:
    """Detect common prompt-injection phrases in untrusted text."""
    if not text:
        return False, []
    hits: list[str] = []
    for pat in _INJECTION_PATTERNS:
        if pat.search(text):
            hits.append(pat.pattern[:60])
    return bool(hits), hits


def prepare_safe_context(raw_text: str, *, max_len: int = MAX_PROMPT_CHARS) -> tuple[str, int, bool]:
    """Redact secrets, strip control chars, neutralize boundary tags, and flag injection."""
    redacted, redaction_count = redact_sensitive_text(raw_text)
    flagged, _hits = detect_prompt_injection(redacted)
    cleaned = sanitize_untrusted_text(redacted, max_len=max_len)
    return cleaned, redaction_count, flagged


def estimate_cost_usd(input_tokens: int | None, output_tokens: int | None) -> str | None:
    """Estimate cost ONLY when pricing is explicitly configured in settings."""
    if settings.AI_INPUT_PRICE_PER_1K is None or settings.AI_OUTPUT_PRICE_PER_1K is None:
        return None
    if input_tokens is None or output_tokens is None:
        return None
    cost = (
        (input_tokens / 1000.0) * settings.AI_INPUT_PRICE_PER_1K
        + (output_tokens / 1000.0) * settings.AI_OUTPUT_PRICE_PER_1K
    )
    return f"{cost:.6f}"


def record_provider_usage(
    db: Session,
    *,
    tenant_id: str,
    provider: str,
    model: str,
    operation: str,
    status: str,
    latency_ms: int,
    input_tokens: int | None = None,
    output_tokens: int | None = None,
    redaction_count: int = 0,
) -> AIProviderUsage:
    row = AIProviderUsage(
        tenant_id=tenant_id,
        provider=provider,
        model=model or "",
        operation=operation,
        status=status,
        latency_ms=max(0, latency_ms),
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        estimated_cost_usd=estimate_cost_usd(input_tokens, output_tokens),
        redaction_count=max(0, redaction_count),
        created_at=datetime.now(timezone.utc),
    )
    db.add(row)
    db.commit()
    return row
