"""Shared integration fixtures backed by the real PostgreSQL and Redis in .env."""

from __future__ import annotations

import secrets
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from starlette.testclient import TestClient

from app.api.v1.deps import ACCESS_COOKIE
from app.config import settings
from app.database import session_scope
from app.integrations.redis import get_redis
from app.main import app as api_app
from app.models import Base
from app.models.assets import Asset
from app.models.billing import UsageRecord
from app.models.enums import VerificationStatus
from app.repositories.assets import AssetRepository
from app.repositories.billing import PlanRepository, SubscriptionRepository
from app.repositories.users import UserRepository

BACKEND_DIR = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session", autouse=True)
def _migrated_database() -> Iterator[None]:
    """Apply the real Alembic migration once for the whole test session."""
    config = Config(str(BACKEND_DIR / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    # Apply migrations without downgrading: the same database may be serving a
    # running stack and Celery workers, so dropping tables is not acceptable.
    # Catalog tables are excluded from per-test truncation below.
    command.upgrade(config, "head")

    # Tests generate many distinct users; avoid unrelated fixed-window collisions.
    settings.api_rate_limit = 10000
    settings.scan_rate_limit = 10000
    yield


@pytest.fixture(autouse=True)
def _clean_state() -> Iterator[None]:
    """Reset database rows and SentinelX Redis keys between tests."""
    # Roles, permissions and plans are seeded by Alembic and are catalog data,
    # not per-test fixtures. Truncating them breaks plan limits and RBAC.
    catalog_tables = {"roles", "permissions", "role_permissions", "plans"}
    engine = create_engine(settings.migration_database_url, pool_pre_ping=True)
    table_names = ", ".join(
        f'"{table.name}"'
        for table in Base.metadata.sorted_tables
        if table.name not in catalog_tables
    )
    with engine.begin() as connection:
        connection.exec_driver_sql("SET LOCAL app.is_admin = 'on'")
        connection.exec_driver_sql(f"TRUNCATE TABLE {table_names} RESTART IDENTITY CASCADE")
    engine.dispose()

    redis_client = get_redis()
    for keys in redis_client.scan_iter(match="sentinelx:*", count=500):
        redis_client.delete(*keys) if isinstance(keys, list) else redis_client.delete(keys)
    yield


@pytest.fixture
def make_client() -> Callable[[], TestClient]:
    """Create an in-process HTTP client; no external HTTP calls are made."""

    def create() -> TestClient:
        return TestClient(app=api_app, base_url="http://testserver")

    return create


def csrf_headers(client: TestClient) -> dict[str, str]:
    token = client.cookies.get("csrf")
    assert token, "CSRF cookie is missing; call GET /health first"
    return {"X-CSRF-Token": token}


def ensure_csrf(client: TestClient) -> str:
    token = client.cookies.get("csrf")
    if not token:
        response = client.get("/health")
        assert response.status_code == 200
        token = client.cookies.get("csrf")
    assert token
    return token


def register_user(
    client: TestClient,
    *,
    email: str | None = None,
    organization_name: str | None = None,
    password: str = "StrongPassw0rd!",
) -> dict[str, Any]:
    ensure_csrf(client)
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": email or f"user-{uuid.uuid4().hex[:12]}@example.com",
            "password": password,
            "full_name": "Integration User",
            "organization_name": organization_name or f"Org {uuid.uuid4().hex[:8]}",
        },
        headers=csrf_headers(client),
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


def create_asset(client: TestClient, value: str | None = None) -> dict[str, Any]:
    ensured = ensure_csrf(client)
    response = client.post(
        "/api/v1/assets",
        json={
            "type": "domain",
            "value": value or f"asset-{uuid.uuid4().hex[:10]}.example.test",
            "labels": {"env": "test"},
        },
        headers={"X-CSRF-Token": ensured},
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


def verify_asset(
    *,
    organization_id: uuid.UUID,
    asset_id: uuid.UUID,
    user_id: uuid.UUID,
    value: str,
    revoked: bool = False,
) -> uuid.UUID:
    """Create a verified ownership challenge and its authorization grant."""
    now = datetime.now(tz=UTC)
    with session_scope(organization_id) as session:
        assets = AssetRepository(session, organization_id)
        verification = assets.create_verification(
            asset_id=asset_id,
            method="dns_txt",
            token_hash=secrets.token_hex(32),
            challenge_target=f"_sentinelx.{value}",
            expires_at=now + timedelta(minutes=30),
        )
        verification.status = VerificationStatus.VERIFIED.value
        verification.verified_at = now
        verification.evidence = {"resolver": "test", "answer": "verified"}
        asset = session.get(Asset, asset_id)
        assert asset is not None
        asset.verification_status = VerificationStatus.VERIFIED.value
        grant = assets.create_grant(
            asset_id=asset_id,
            verification_id=verification.id,
            scope=[value],
            issued_by=user_id,
            expires_at=now + timedelta(days=1),
        )
        if revoked:
            grant.revoked_at = now
        session.flush()
        return grant.id


def set_plan_limits(organization_id: uuid.UUID, **limits: object) -> None:
    with session_scope(is_admin=True) as session:
        subscription = SubscriptionRepository(session, organization_id).current()
        code = subscription.plan_code if subscription else "free"
        plan = PlanRepository(session).get_by_code(code)
        assert plan is not None
        merged = dict(plan.limits or {})
        merged.update(limits)
        plan.limits = merged
        session.flush()


def record_scan_usage(organization_id: uuid.UUID, quantity: int) -> None:
    now = datetime.now(tz=UTC)
    with session_scope(organization_id) as session:
        session.add(
            UsageRecord(
                organization_id=organization_id,
                metric="scans",
                quantity=quantity,
                period_start=now.replace(day=1, hour=0, minute=0, second=0, microsecond=0),
                period_end=now,
            )
        )
        session.flush()


def revoke_access(user_id: uuid.UUID) -> None:
    with session_scope(is_admin=True) as session:
        user = UserRepository(session).get_by_id(user_id)
        assert user is not None
        user.token_version += 1
        session.flush()


def set_access_cookie(client: TestClient, token: str) -> None:
    ensure_csrf(client)
    client.cookies.set(ACCESS_COOKIE, token)
