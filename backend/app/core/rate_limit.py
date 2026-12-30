"""Thread-safe in-memory sliding-window login rate limiter."""

from collections import deque
import threading
import time

from app.core.config import settings


class LoginRateLimiter:
    """Track recent failed login attempts per key (client IP + email)."""

    def __init__(self, max_attempts: int | None = None, window_seconds: int | None = None) -> None:
        self._max_attempts = max_attempts or settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS
        self._window_seconds = window_seconds or settings.LOGIN_RATE_LIMIT_WINDOW_SECONDS
        self._attempts: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> deque[float]:
        bucket = self._attempts.setdefault(key, deque())
        cutoff = now - self._window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        return bucket

    def is_limited(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            bucket = self._prune(key, now)
            return len(bucket) >= self._max_attempts

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            bucket = self._prune(key, now)
            bucket.append(now)

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._attempts.clear()
            else:
                self._attempts.pop(key, None)


login_rate_limiter = LoginRateLimiter()
registration_rate_limiter = LoginRateLimiter(
    max_attempts=settings.REGISTRATION_RATE_LIMIT_MAX_ATTEMPTS,
    window_seconds=settings.REGISTRATION_RATE_LIMIT_WINDOW_SECONDS,
)
ai_rate_limiter = LoginRateLimiter(
    max_attempts=settings.AI_RATE_LIMIT_MAX_ATTEMPTS,
    window_seconds=settings.AI_RATE_LIMIT_WINDOW_SECONDS,
)
soar_rate_limiter = LoginRateLimiter(
    max_attempts=settings.SOAR_RATE_LIMIT_MAX_ATTEMPTS,
    window_seconds=settings.SOAR_RATE_LIMIT_WINDOW_SECONDS,
)
