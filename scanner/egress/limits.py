"""Rate, concurrency, and byte-budget enforcement at the egress boundary."""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager

from scanner.egress.errors import EgressError


class RateLimiter:
    """Fixed-window sliding limiter; non-blocking and thread-safe."""

    def __init__(self, capacity: int, window: float = 1.0, clock=None) -> None:
        self.capacity = max(1, int(capacity))
        self.window = float(window)
        self.clock = clock or time.monotonic
        self._events: list[float] = []
        self._lock = threading.Lock()

    def check(self, key: str = "") -> None:
        now = float(self.clock())
        with self._lock:
            cutoff = now - self.window
            while self._events and self._events[0] <= cutoff:
                self._events.pop(0)
            if len(self._events) >= self.capacity:
                raise EgressError("Request rate limit exceeded", code="RATE_LIMITED", status=429)
            self._events.append(now)


class ConcurrencyLimiter:
    """Hard concurrency cap; acquisition fails immediately when saturated."""

    def __init__(self, capacity: int) -> None:
        self.capacity = max(1, int(capacity))
        self._active = 0
        self._lock = threading.Lock()

    @contextmanager
    def acquire(self) -> Iterator[None]:
        with self._lock:
            if self._active >= self.capacity:
                raise EgressError("Concurrency limit exceeded", code="CONCURRENCY_LIMITED", status=429)
            self._active += 1
        try:
            yield
        finally:
            with self._lock:
                self._active -= 1


class ByteBudget:
    """Tracks response bytes and refuses to buffer more than the policy allows."""

    def __init__(self, max_bytes: int) -> None:
        self.max_bytes = max(1, int(max_bytes))
        self.used = 0

    def consume(self, amount: int) -> None:
        self.used += max(0, int(amount))
        if self.used > self.max_bytes:
            raise EgressError("Response exceeds maximum size", code="RESPONSE_TOO_LARGE", status=413)

    def remaining(self) -> int:
        return max(0, self.max_bytes - self.used)
