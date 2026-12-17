"""Tenant isolation must hold at both the API and PostgreSQL RLS layers."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import func, select, text

from app.database import SessionLocal, session_scope
from app.models.assets import Asset
from tests.conftest import create_asset, register_user

pytestmark = [pytest.mark.integration, pytest.mark.security]


def test_cross_tenant_api_read_is_denied(make_client) -> None:
    with make_client() as org_a, make_client() as org_b:
        register_user(org_a)
        register_user(org_b)
        asset = create_asset(org_a)

        response = org_b.get(f"/api/v1/assets/{asset['id']}")

        assert response.status_code == 404
        assert response.json()["error"]["code"] == "NOT_FOUND"


def test_rls_blocks_cross_tenant_direct_query(make_client) -> None:
    with make_client() as client:
        user = register_user(client)
        org_a = uuid.UUID(user["organization"]["id"])
        user_id = uuid.UUID(user["user"]["id"])
        value = f"rls-{uuid.uuid4().hex[:10]}.example.test"

        with session_scope(org_a) as session:
            session.add(
                Asset(
                    organization_id=org_a,
                    type="domain",
                    value=value,
                    display_value=value,
                    labels={},
                )
            )
            session.flush()

        org_b = uuid.uuid4()
        with session_scope(org_b) as session:
            count = session.scalar(
                select(func.count())
                .select_from(Asset)
                .where(Asset.organization_id == org_a, Asset.value == value)
            )
        assert count == 0
        assert user_id is not None


def test_rls_context_does_not_leak_through_pool_reuse(make_client) -> None:
    """A pooled connection must not retain the previous transaction's tenant."""
    from app.database import tenant_context

    with make_client() as client:
        user = register_user(client)
        org_a = uuid.UUID(user["organization"]["id"])
        value = f"pool-{uuid.uuid4().hex[:10]}.example.test"

        with session_scope(org_a) as session:
            session.add(
                Asset(
                    organization_id=org_a,
                    type="domain",
                    value=value,
                    display_value=value,
                    labels={},
                )
            )
            session.flush()

        connection = SessionLocal.kw["bind"].connect()
        try:
            with tenant_context(org_a):
                first = connection.execute(
                    text("SELECT count(*) FROM assets WHERE value = :value"), {"value": value}
                ).scalar()
            connection.commit()
            with tenant_context(uuid.uuid4()):
                second = connection.execute(
                    text("SELECT count(*) FROM assets WHERE value = :value"), {"value": value}
                ).scalar()
            connection.rollback()
        finally:
            connection.close()

        assert first == 1
        assert second == 0


def test_platform_admin_can_read_all_organizations(make_client) -> None:
    from app.repositories.users import UserRepository

    with make_client() as admin_client, make_client() as other_client:
        admin = register_user(admin_client)
        other = register_user(other_client)
        admin_id = uuid.UUID(admin["user"]["id"])

        with session_scope(is_admin=True) as session:
            user = UserRepository(session).get_by_id(admin_id)
            assert user is not None
            user.is_platform_admin = True
            session.flush()

        response = admin_client.get("/api/v1/admin/organizations")
        assert response.status_code == 200
        names = {item["name"] for item in response.json()["items"]}
        assert admin["organization"]["name"] in names
        assert other["organization"]["name"] in names
