"""Platform-administrator operations (all other contexts are rejected)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import redis
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.config import settings
from app.database import check_database, check_gate_database
from app.errors import NotFoundError
from app.integrations.redis import get_redis
from app.models.assets import AssetVerification
from app.models.enums import AuditAction, VerificationMethod
from app.models.identity import Organization, OrganizationMember, User
from app.models.scans import Scan
from app.repositories.users import UserRepository
from app.schemas.admin import (
    AdminOrganizationOut,
    AdminScanOut,
    AdminUserOut,
    AuditLogOut,
    SystemHealthOut,
)
from app.security.audit import append_audit_log
from app.security.context import AuthContext
from app.security.rate_limit import enforce_rate_limit
from app.services.permissions import require_platform_admin

_AUDIT_SELECT = text(
    "SELECT id::text, sequence, organization_id::text, actor_id::text, action, target_type, "
    "target_id, details, created_at, hash, prev_hash FROM audit_logs "
    "ORDER BY sequence DESC LIMIT :limit OFFSET :offset"
)


class AdminService:
    def __init__(self, session: Session, ctx: AuthContext) -> None:
        require_platform_admin(ctx.is_platform_admin)
        self.session = session
        self.ctx = ctx
        self.users = UserRepository(session)

    def list_users(self, *, page: int, page_size: int) -> tuple[list[AdminUserOut], int]:
        rows, total = self.users.list_all(offset=(page - 1) * page_size, limit=page_size)
        return [
            AdminUserOut(
                id=user.id,
                email=user.email,
                full_name=user.full_name,
                is_active=user.is_active,
                is_platform_admin=user.is_platform_admin,
                mfa_enabled=user.mfa_enabled,
                token_version=user.token_version,
                created_at=user.created_at,
            )
            for user in rows
        ], total

    def list_organizations(self, *, page: int, page_size: int) -> tuple[list[AdminOrganizationOut], int]:
        total = int(self.session.scalar(select(func.count()).select_from(Organization)) or 0)
        rows = self.session.execute(
            select(Organization, func.count(Organization.id).label("member_count"))
            .outerjoin(
                OrganizationMember,
                Organization.id == OrganizationMember.organization_id,
            )
            .group_by(Organization.id)
            .order_by(Organization.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
        return [
            AdminOrganizationOut(
                id=org.id,
                name=org.name,
                slug=org.slug,
                deleted_at=org.deleted_at,
                created_at=org.created_at,
                member_count=int(member_count),
            )
            for org, member_count in rows
        ], total

    def list_scans(self, *, page: int, page_size: int) -> tuple[list[AdminScanOut], int]:
        total = int(self.session.scalar(select(func.count()).select_from(Scan)) or 0)
        rows = self.session.scalars(
            select(Scan).order_by(Scan.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
        ).all()
        return [
            AdminScanOut(
                id=scan.id,
                organization_id=scan.organization_id,
                asset_id=scan.asset_id,
                status=scan.status,
                created_at=scan.created_at,
            )
            for scan in rows
        ], total

    def audit_logs(self, *, page: int, page_size: int) -> tuple[list[AuditLogOut], int]:
        total = int(self.session.scalar(text("SELECT count(*) FROM audit_logs")) or 0)
        rows = self.session.execute(
            _AUDIT_SELECT, {"limit": page_size, "offset": (page - 1) * page_size}
        ).mappings().all()
        return [
            AuditLogOut(
                id=uuid.UUID(str(row["id"])),
                sequence=int(row["sequence"]),
                organization_id=uuid.UUID(str(row["organization_id"])) if row["organization_id"] else None,
                actor_id=uuid.UUID(str(row["actor_id"])) if row["actor_id"] else None,
                action=str(row["action"]),
                target_type=row["target_type"],
                target_id=row["target_id"],
                details=dict(row["details"] or {}),
                created_at=row["created_at"],
                hash=str(row["hash"]),
                prev_hash=str(row["prev_hash"]),
            )
            for row in rows
        ], total

    def verify_audit_chain(self) -> bool:
        return bool(self.session.scalar(text("SELECT verify_audit_chain()")))

    def approve_manual_verification(
        self, verification_id: uuid.UUID, *, note: str | None = None
    ) -> dict[str, Any]:
        verification = self.session.execute(
            select(AssetVerification).where(
                AssetVerification.id == verification_id,
                AssetVerification.method == VerificationMethod.MANUAL_IP.value,
                AssetVerification.verified_at.is_(None),
                AssetVerification.revoked_at.is_(None),
            )
        ).scalar_one_or_none()
        if verification is None or verification.expires_at <= datetime.now(tz=UTC):
            raise NotFoundError("Pending manual verification not found")
        from app.security.context import AuthContext
        from app.services.assets import AssetService

        asset_service = AssetService(
            self.session,
            AuthContext(
                user_id=self.ctx.user_id,
                organization_id=verification.organization_id,
                role="ADMIN",
                email=self.ctx.email,
                token_version=self.ctx.token_version,
                jti=self.ctx.jti,
                is_platform_admin=True,
            ),
        )
        result = asset_service.approve_manual_verification(
            verification_id, is_platform_admin=True, note=note
        )
        return result.model_dump(mode="json")

    def promote_admin(self, email: str, *, actor_id: uuid.UUID | None = None) -> User:
        enforce_rate_limit("admin:promote", 20, 3600)
        user = self.users.get_by_email(email.strip().lower())
        if user is None:
            raise NotFoundError("User not found")
        user.is_platform_admin = True
        self.session.flush()
        append_audit_log(
            self.session,
            action=AuditAction.PLATFORM_ADMIN_PROMOTED.value,
            actor_id=actor_id or self.ctx.user_id,
            target_type="user",
            target_id=str(user.id),
        )
        return user

    def system_health(self) -> SystemHealthOut:
        database_ok = False
        redis_ok = False
        broker_ok = False
        migrations_current = False
        try:
            check_database()
            check_gate_database()
            database_ok = True
        except Exception:
            database_ok = False
        try:
            get_redis().ping()
            redis_ok = True
        except (redis.RedisError, OSError):
            redis_ok = False
        try:
            from alembic.config import Config
            from alembic.script import ScriptDirectory

            from app.database import engine

            config = Config(str(__import__("pathlib").Path(__file__).resolve().parents[2] / "alembic.ini"))
            head = ScriptDirectory.from_config(config).get_current_head()
            with engine.connect() as connection:
                current = connection.execute(text("SELECT version_num FROM alembic_version")).scalar()
            migrations_current = bool(head and current == head)
        except Exception:
            migrations_current = False
        try:
            from app.workers.celery_app import celery_app

            inspector = celery_app.control.inspect(timeout=1)
            broker_ok = bool(inspector.ping())
        except Exception:
            broker_ok = False
        return SystemHealthOut(
            database=database_ok,
            redis=redis_ok,
            migrations_current=migrations_current,
            celery_broker=broker_ok,
            environment=settings.environment,
        )
