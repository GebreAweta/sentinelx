"""Redis-backed rate limiting and progressive authentication lockout."""

from __future__ import annotations

import time

import redis

from app.errors import RateLimitError
from app.integrations.redis import get_redis

_PREFIX = "sentinelx:rl:"
_AUTH_PREFIX = "sentinelx:auth:"


def enforce_rate_limit(key: str, limit: int, window_seconds: int) -> None:
    """Fixed-window counter; fails closed when Redis is unavailable."""
    redis_client = get_redis()
    redis_key = f"{_PREFIX}{key}:{int(time.time()) // window_seconds}"
    try:
        count = redis_client.incr(redis_key)
        if count == 1:
            redis_client.expire(redis_key, window_seconds + 1)
    except (redis.RedisError, OSError) as exc:  # pragma: no cover
        raise RateLimitError("Rate limiter is unavailable", retry_after=30, code="RATE_LIMITER_UNAVAILABLE") from exc
    if count > limit:
        raise RateLimitError("Too many requests", retry_after=window_seconds, code="RATE_LIMITED")


def check_lockout(subject: str) -> None:
    redis_client = get_redis()
    locked_until = redis_client.get(f"{_AUTH_PREFIX}lock:{subject}")
    if locked_until and float(locked_until) > time.time():
        raise RateLimitError(
            "Account temporarily locked",
            retry_after=int(float(locked_until) - time.time()),
            code="ACCOUNT_LOCKED",
        )


def register_failure(subject: str, *, max_attempts: int = 5, base_delay_seconds: int = 5) -> int:
    """Record a failed authentication attempt and lock progressively."""
    redis_client = get_redis()
    key = f"{_AUTH_PREFIX}fail:{subject}"
    attempts = int(redis_client.get(key) or 0) + 1
    redis_client.setex(key, 900, attempts)
    if attempts >= max_attempts:
        delay = min(900, base_delay_seconds * (2 ** min(attempts - max_attempts, 6)))
        redis_client.setex(f"{_AUTH_PREFIX}lock:{subject}", delay, time.time() + delay)
        raise RateLimitError("Account temporarily locked", retry_after=delay, code="ACCOUNT_LOCKED")
    return attempts


def clear_lockout(subject: str) -> None:
    redis_client = get_redis()
    redis_client.delete(f"{_AUTH_PREFIX}fail:{subject}", f"{_AUTH_PREFIX}lock:{subject}")
