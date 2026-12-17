"""Readiness probes for database, Redis, migrations and Celery broker."""

from __future__ import annotations

import pathlib
from typing import Any

import redis
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import text

from app.config import settings
from app.database import check_database, check_gate_database, engine
from app.integrations.redis import get_redis


def readiness_report() -> dict[str, Any]:
    database = False
    migrations_current = False
    redis_ok = False
    broker_ok = False
    try:
        check_database()
        check_gate_database()
        database = True
    except Exception:
        database = False
    try:
        get_redis().ping()
        redis_ok = True
    except (redis.RedisError, OSError):
        redis_ok = False
    try:
        config = Config(str(pathlib.Path(__file__).resolve().parents[2] / "alembic.ini"))
        head = ScriptDirectory.from_config(config).get_current_head()
        with engine.connect() as connection:
            current = connection.execute(text("SELECT version_num FROM alembic_version")).scalar()
        migrations_current = bool(head and current == head)
    except Exception:
        migrations_current = False
    try:
        from app.workers.celery_app import celery_app

        broker_ok = bool(celery_app.control.inspect(timeout=1).ping())
    except Exception:
        broker_ok = False
    return {
        "database": database,
        "redis": redis_ok,
        "migrations_current": migrations_current,
        "celery_broker": broker_ok,
        "environment": settings.environment,
    }
