"""Global async token bucket rate limiter (<= 24 RPM across all coroutines & retries)."""

from __future__ import annotations

import asyncio
import random
import time
from typing import Any, Awaitable, Callable, TypeVar

from src.config import get_settings

T = TypeVar("T")


class GlobalTokenBucket:
    """Coroutine-safe global rate limiter enforcing at most `rpm` calls per 60 seconds."""

    def __init__(self, rpm: int = 24) -> None:
        if rpm <= 0:
            raise ValueError("rpm harus > 0")
        self.rpm = rpm
        self.min_interval = 60.0 / float(rpm)
        self._lock = asyncio.Lock()
        self._next_available: float = 0.0
        self.acquire_timestamps: list[float] = []

    async def acquire(self) -> float:
        """Wait until a global token slot is available; return monotonic acquisition time."""
        async with self._lock:
            now = time.monotonic()
            if self._next_available > now:
                wait_seconds = self._next_available - now
                await asyncio.sleep(wait_seconds)
                now = time.monotonic()
            self._next_available = max(now, self._next_available) + self.min_interval
            self.acquire_timestamps.append(now)
            return now


_netra_bucket: GlobalTokenBucket | None = None


def get_netra_bucket() -> GlobalTokenBucket:
    """Return singleton GlobalTokenBucket configured from NETRA_MAX_RPM."""
    global _netra_bucket
    if _netra_bucket is None:
        settings = get_settings()
        _netra_bucket = GlobalTokenBucket(rpm=settings.NETRA_MAX_RPM)
    return _netra_bucket


def _extract_status_and_retry_after(exc: Exception) -> tuple[int | None, float | None]:
    status = getattr(exc, "status_code", None)
    resp = getattr(exc, "response", None)
    retry_after: float | None = None

    if resp is not None:
        if status is None:
            status = getattr(resp, "status_code", None)
        headers = getattr(resp, "headers", None)
        if headers:
            ra_raw = headers.get("Retry-After") or headers.get("retry-after")
            if ra_raw:
                try:
                    retry_after = float(ra_raw)
                except ValueError:
                    retry_after = None

    return status, retry_after


async def call_with_rate_limit(
    bucket: GlobalTokenBucket,
    fn: Callable[[], Awaitable[T]],
    *,
    max_retries: int = 3,
    base_backoff: float = 2.0,
) -> T:
    """Execute async callable `fn` with global token acquisition on EVERY attempt and retry."""
    last_exc: Exception | None = None
    for attempt in range(max_retries + 1):
        await bucket.acquire()
        try:
            return await fn()
        except Exception as exc:
            last_exc = exc
            status, retry_after = _extract_status_and_retry_after(exc)
            is_retryable = status in (429, 500, 502, 503, 504) or isinstance(
                exc, (TimeoutError, asyncio.TimeoutError)
            )
            if not is_retryable or attempt >= max_retries:
                raise

            jitter = random.uniform(0.1, 0.8)
            delay = retry_after if retry_after is not None else (base_backoff * (2**attempt))
            await asyncio.sleep(delay + jitter)

    assert last_exc is not None
    raise last_exc
