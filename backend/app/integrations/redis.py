"""Redis client factory for sessions, rate limits and Celery connectivity checks."""

from __future__ import annotations

from functools import lru_cache

import redis

from app.config import settings


@lru_cache(maxsize=1)
def get_redis() -> redis.Redis:
    return redis.Redis.from_url(settings.redis_url, decode_responses=True, socket_connect_timeout=2, socket_timeout=2)


def check_redis() -> None:
    client = get_redis()
    if not client.ping():
        raise RuntimeError("Redis ping failed")
