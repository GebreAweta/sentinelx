"""Organization, member, invitation and scan policy data access."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.errors import NotFoundError
from app.models.assets import ScanPolicy
from app.models.enums import MODULE_NAMES
from app.models.identity import Invitation, Organization, OrganizationMember


class OrganizationRepository:
    def __init__(self, session: Session, organization_id: uuid.UUID | None = None) -> None:
        self.session = session
        self.organization_id = organization_id

    def create(self, name: str, slug: str) -> Organization:
        org = Organization(name=name, slug=slug)
        self.session.add(org)
        self.session.flush()
        return org

    def get(self, organization_id: uuid.UUID | None = None) -> Organization | None:
        target = organization_id or self.organization_id
        if target is None:
            return None
        return self.session.execute(
            select(Organization).where(Organization.id == target, Organization.deleted_at.is_(None))
        ).scalar_one_or_none()

    def require(self, organization_id: uuid.UUID | None = None) -> Organization:
        org = self.get(organization_id)
        if org is None:
            raise NotFoundError("Organization not found")
        return org

    def save(self, organization: Organization) -> None:
        self.session.add(organization)
        self.session.flush()

    def add_member(self, organization_id: uuid.UUID, user_id: uuid.UUID, role: str) -> OrganizationMember:
        member = OrganizationMember(organization_id=organization_id, user_id=user_id, role=role)
        self.session.add(member)
        self.session.flush()
        return member

    def get_member(self, user_id: uuid.UUID, organization_id: uuid.UUID | None = None) -> OrganizationMember | None:
        org_id = organization_id or self.organization_id
        return self.session.execute(
            select(OrganizationMember).where(
                OrganizationMember.user_id == user_id,
                OrganizationMember.organization_id == org_id,
                OrganizationMember.is_active.is_(True),
            )
        ).scalar_one_or_none()

    def list_members(self, *, offset: int, limit: int) -> tuple[list[tuple[OrganizationMember, Any]], int]:
        stmt = (
            select(OrganizationMember, OrganizationMember.user_id)
            .where(OrganizationMember.organization_id == self.organization_id)
            .order_by(OrganizationMember.created_at.desc())
        )
        total = int(
            self.session.scalar(
                select(func.count()).select_from(
                    select(OrganizationMember)
                    .where(OrganizationMember.organization_id == self.organization_id)
                    .subquery()
                )
            )
            or 0
        )
        rows = list(self.session.execute(stmt.offset(offset).limit(limit)).all())
        return rows, total

    def delete_member(self, member: OrganizationMember) -> None:
        self.session.delete(member)
        self.session.flush()

    def create_invitation(
        self,
        *,
        organization_id: uuid.UUID,
        email: str,
        role: str,
        token_hash: str,
        expires_at: datetime,
        invited_by: uuid.UUID,
    ) -> Invitation:
        invitation = Invitation(
            organization_id=organization_id,
            email=email,
            role=role,
            token_hash=token_hash,
            expires_at=expires_at,
            invited_by=invited_by,
        )
        self.session.add(invitation)
        self.session.flush()
        return invitation

    def lookup_invitation(self, token_hash: str) -> dict[str, Any] | None:
        """RLS-safe token lookup through a narrowly scoped SECURITY DEFINER function."""
        result = self.session.execute(
            text(
                "SELECT id::text, organization_id::text, email, role, expires_at, accepted_at, revoked_at "
                "FROM get_invitation_by_hash(:token_hash)"
            ),
            {"token_hash": token_hash},
        ).mappings().first()
        return dict(result) if result else None

    def list_invitations(self, *, offset: int, limit: int) -> tuple[list[Invitation], int]:
        base = select(Invitation).where(Invitation.organization_id == self.organization_id)
        total = int(self.session.scalar(select(func.count()).select_from(base.subquery())) or 0)
        rows = list(
            self.session.scalars(
                base.order_by(Invitation.created_at.desc()).offset(offset).limit(limit)
            ).all()
        )
        return rows, total

    def get_invitation(self, invitation_id: uuid.UUID) -> Invitation | None:
        return self.session.execute(
            select(Invitation).where(
                Invitation.id == invitation_id, Invitation.organization_id == self.organization_id
            )
        ).scalar_one_or_none()

    def get_or_create_scan_policy(self, organization_id: uuid.UUID) -> ScanPolicy:
        policy = self.session.execute(
            select(ScanPolicy).where(ScanPolicy.organization_id == organization_id)
        ).scalar_one_or_none()
        if policy is None:
            policy = ScanPolicy(
                organization_id=organization_id,
                allowed_modules=list(MODULE_NAMES),
                max_scans_per_day=10,
                max_concurrent_scans=2,
                max_duration_seconds=900,
                limits={},
            )
            self.session.add(policy)
            self.session.flush()
        return policy
