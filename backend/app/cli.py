"""Maintenance CLI (for example ``python -m app.cli promote-admin``)."""

from __future__ import annotations

import argparse
import uuid
from collections.abc import Sequence

from app.database import session_scope
from app.models.enums import AuditAction
from app.repositories.users import UserRepository
from app.security.audit import append_audit_log


def _active_organization_id(user_id: uuid.UUID) -> uuid.UUID | None:
    with session_scope(is_admin=True) as session:
        membership = UserRepository(session).active_membership(user_id)
        return membership.organization_id if membership else None


def promote_admin(email: str) -> int:
    normalized = email.strip().lower()
    with session_scope(is_admin=True) as session:
        users = UserRepository(session)
        user = users.get_by_email(normalized)
        if user is None:
            print(f"No user found for {normalized}")
            return 1
        organization_id = _active_organization_id(user.id)
        if not user.is_platform_admin:
            user.is_platform_admin = True
            append_audit_log(
                session,
                action=AuditAction.PLATFORM_ADMIN_PROMOTED.value,
                organization_id=organization_id,
                actor_id=user.id,
                target_type="user",
                target_id=str(user.id),
                details={"email": normalized},
            )
        print(f"Platform admin active for {normalized}")
    return 0


def revoke_admin(email: str) -> int:
    normalized = email.strip().lower()
    with session_scope(is_admin=True) as session:
        users = UserRepository(session)
        user = users.get_by_email(normalized)
        if user is None:
            print(f"No user found for {normalized}")
            return 1
        organization_id = _active_organization_id(user.id)
        if user.is_platform_admin:
            user.is_platform_admin = False
            append_audit_log(
                session,
                action=AuditAction.PLATFORM_ADMIN_PROMOTED.value,
                organization_id=organization_id,
                actor_id=user.id,
                target_type="user",
                target_id=str(user.id),
                details={"email": normalized, "revoked": True},
            )
        print(f"Platform admin revoked for {normalized}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="SentinelX backend maintenance")
    subparsers = parser.add_subparsers(dest="command", required=True)

    promote = subparsers.add_parser("promote-admin", help="Grant platform administrator role")
    promote.add_argument("--email", required=True)

    revoke = subparsers.add_parser("revoke-admin", help="Remove platform administrator role")
    revoke.add_argument("--email", required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "promote-admin":
        return promote_admin(args.email)
    if args.command == "revoke-admin":
        return revoke_admin(args.email)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
