"""Passwords are stored as Argon2id hashes, never as plaintext."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select

from app.database import session_scope
from app.models.identity import User
from tests.conftest import register_user

pytestmark = [pytest.mark.integration, pytest.mark.security]


def test_registered_password_is_stored_as_argon2id_hash(make_client) -> None:
    password = "Argon2-At-Rest-Passw0rd!"
    with make_client() as client:
        user = register_user(client, password=password)
        user_id = uuid.UUID(user["user"]["id"])

        with session_scope(is_admin=True) as session:
            stored = session.scalar(select(User.password_hash).where(User.id == user_id))

        assert stored
        assert stored.startswith("$argon2id$")
        assert "m=65536,t=3,p=4" in stored
        assert password not in stored
