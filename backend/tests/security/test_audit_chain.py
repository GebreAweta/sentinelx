"""Audit events must be append-only and hash-chained."""

from __future__ import annotations

import pytest
from sqlalchemy import text

from app.database import session_scope
from tests.conftest import register_user

pytestmark = [pytest.mark.integration, pytest.mark.security]


def test_audit_chain_is_valid_and_append_only(make_client) -> None:
    with make_client() as client:
        register_user(client)

    with session_scope(is_admin=True) as session:
        valid = session.execute(text("SELECT verify_audit_chain()")).scalar()
        assert valid is True

        with pytest.raises(Exception, match="audit_logs is append-only"):
            session.execute(
                text("UPDATE audit_logs SET action = 'TAMPERED' WHERE id = (SELECT id FROM audit_logs LIMIT 1)")
            )
            session.flush()
