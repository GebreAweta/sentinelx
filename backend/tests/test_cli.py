"""Maintenance CLI coverage."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text

from app.cli import main
from app.database import session_scope
from app.models.enums import AuditAction
from app.repositories.users import UserRepository
from tests.conftest import register_user

pytestmark = pytest.mark.integration


def test_promote_admin_cli_sets_flag_and_audits(make_client) -> None:
    with make_client() as client:
        user = register_user(client)
        email = user["user"]["email"]

        assert main(["promote-admin", "--email", email]) == 0

        with session_scope(is_admin=True) as session:
            stored = UserRepository(session).get_by_id(uuid.UUID(user["user"]["id"]))
            assert stored is not None
            assert stored.is_platform_admin is True
            actions = session.execute(
                text("SELECT action FROM audit_logs WHERE action = :action"),
                {"action": AuditAction.PLATFORM_ADMIN_PROMOTED.value},
            ).scalars().all()
            assert AuditAction.PLATFORM_ADMIN_PROMOTED.value in actions
