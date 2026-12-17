"""Organization and team management business logic."""

from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from app.database import tenant_context
from app.errors import AuthorizationError, ConflictError, NotFoundError, ValidationError
from app.integrations.email import get_email_adapter
from app.models.enums import AuditAction, OrganizationRole, PlanCode
from app.repositories.billing import PlanRepository, SubscriptionRepository
from app.repositories.organizations import OrganizationRepository
from app.repositories.users import UserRepository
from app.schemas.organization import (
    InvitationCreate,
    InvitationOut,
    MemberOut,
    MemberUpdate,
    OrganizationCreate,
    OrganizationOut,
    OrganizationUpdate,
    ScanPolicyOut,
    ScanPolicyUpdate,
)
from app.security.audit import append_audit_log
from app.security.context import AuthContext
from app.security.refresh import generate_refresh_token, hash_token
from app.services.permissions import require_admin_role, require_owner_role

_INVITE_TTL_DAYS = 7


class OrganizationService:
    def __init__(self, session: Session, ctx: AuthContext) -> None:
        self.session = session
        self.ctx = ctx
        self.organizations = OrganizationRepository(session, ctx.organization_id)
        self.users = UserRepository(session)

    def list(self) -> list[OrganizationOut]:
        memberships = self.users.list_organizations_for_user(self.ctx.user_id)
        result: list[OrganizationOut] = []
        for membership in memberships:
            org = self.organizations.get(membership.organization_id)
            if org is not None:
                result.append(OrganizationOut.model_validate(org))
        return result

    def get(self, organization_id: uuid.UUID) -> OrganizationOut:
        if organization_id != self.ctx.organization_id:
            # Cross-tenant IDs must never be accepted from the client.
            raise NotFoundError("Organization not found")
        return OrganizationOut.model_validate(self.organizations.require(organization_id))

    def create(self, request: OrganizationCreate) -> OrganizationOut:
        slug_base = "-".join(
            part for part in "".join(ch if ch.isalnum() else " " for ch in request.name).lower().split()
        )[:40] or "organization"
        slug = f"{slug_base}-{secrets.token_hex(3)}"
        with tenant_context(None):
            org = self.organizations.create(request.name.strip(), slug)
            self.organizations.add_member(org.id, self.ctx.user_id, OrganizationRole.OWNER.value)
            plan = PlanRepository(self.session).get_by_code(PlanCode.FREE.value)
            if plan:
                SubscriptionRepository(self.session, org.id).create(organization_id=org.id, plan=plan)
            self.organizations.get_or_create_scan_policy(org.id)
            append_audit_log(
                self.session,
                action=AuditAction.ORGANIZATION_CREATED.value,
                organization_id=org.id,
                actor_id=self.ctx.user_id,
                target_type="organization",
                target_id=str(org.id),
            )
        return OrganizationOut.model_validate(org)

    def update(self, organization_id: uuid.UUID, request: OrganizationUpdate) -> OrganizationOut:
        self.get(organization_id)
        require_admin_role(self.ctx.role)
        org = self.organizations.require(organization_id)
        org.name = request.name.strip()
        with tenant_context(organization_id, is_admin=self.ctx.is_platform_admin):
            append_audit_log(
                self.session,
                action=AuditAction.ORGANIZATION_UPDATED.value,
                organization_id=organization_id,
                actor_id=self.ctx.user_id,
                target_type="organization",
                target_id=str(organization_id),
            )
        return OrganizationOut.model_validate(org)

    # -- members ------------------------------------------------------------------
    def list_members(self, organization_id: uuid.UUID, *, page: int, page_size: int) -> tuple[list[MemberOut], int]:
        self.get(organization_id)
        rows, total = self.organizations.list_members(offset=(page - 1) * page_size, limit=page_size)
        items: list[MemberOut] = []
        for member, _ in rows:
            user = self.users.get_by_id(member.user_id)
            if user is None:
                continue
            items.append(
                MemberOut(
                    user_id=user.id,
                    email=user.email,
                    full_name=user.full_name,
                    role=member.role,
                    is_active=member.is_active,
                    joined_at=member.created_at,
                )
            )
        return items, total

    def get_member(self, organization_id: uuid.UUID, user_id: uuid.UUID) -> MemberOut:
        self.get(organization_id)
        member = self.organizations.get_member(user_id, organization_id)
        user = self.users.get_by_id(user_id)
        if member is None or user is None:
            raise NotFoundError("Member not found")
        return MemberOut(
            user_id=user.id,
            email=user.email,
            full_name=user.full_name,
            role=member.role,
            is_active=member.is_active,
            joined_at=member.created_at,
        )

    def update_member(self, organization_id: uuid.UUID, user_id: uuid.UUID, request: MemberUpdate) -> MemberOut:
        self.get(organization_id)
        require_admin_role(self.ctx.role)
        if user_id == self.ctx.user_id:
            raise AuthorizationError("You cannot change your own membership role")
        member = self.organizations.get_member(user_id, organization_id)
        if member is None:
            raise NotFoundError("Member not found")
        if member.role == OrganizationRole.OWNER.value and request.role != OrganizationRole.OWNER.value:
            require_owner_role(self.ctx.role)
        member.role = request.role.value
        if request.is_active is not None:
            member.is_active = request.is_active
        append_audit_log(
            self.session,
            action=AuditAction.MEMBER_UPDATED.value,
            organization_id=organization_id,
            actor_id=self.ctx.user_id,
            target_type="user",
            target_id=str(user_id),
            details={"role": member.role},
        )
        return self.get_member(organization_id, user_id)

    def remove_member(self, organization_id: uuid.UUID, user_id: uuid.UUID) -> None:
        self.get(organization_id)
        require_admin_role(self.ctx.role)
        member = self.organizations.get_member(user_id, organization_id)
        if member is None:
            raise NotFoundError("Member not found")
        if member.role == OrganizationRole.OWNER.value:
            require_owner_role(self.ctx.role)
            owners = [
                item
                for item in self.session.query(type(member)).filter(
                    type(member).organization_id == organization_id,
                    type(member).role == OrganizationRole.OWNER.value,
                    type(member).is_active.is_(True),
                ).all()
            ]
            if len(owners) <= 1:
                raise ConflictError("The last owner cannot be removed", code="LAST_OWNER")
        self.organizations.delete_member(member)
        append_audit_log(
            self.session,
            action=AuditAction.MEMBER_REMOVED.value,
            organization_id=organization_id,
            actor_id=self.ctx.user_id,
            target_type="user",
            target_id=str(user_id),
        )

    # -- invitations --------------------------------------------------------------
    def list_invitations(self, organization_id: uuid.UUID, *, page: int, page_size: int) -> tuple[list[InvitationOut], int]:
        self.get(organization_id)
        rows, total = self.organizations.list_invitations(offset=(page - 1) * page_size, limit=page_size)
        return [InvitationOut.model_validate(row) for row in rows], total

    def invite(self, organization_id: uuid.UUID, request: InvitationCreate) -> InvitationOut:
        self.get(organization_id)
        require_admin_role(self.ctx.role)
        email = str(request.email).strip().lower()
        token = generate_refresh_token()
        invitation = self.organizations.create_invitation(
            organization_id=organization_id,
            email=email,
            role=request.role.value,
            token_hash=hash_token(token),
            expires_at=datetime.now(tz=UTC) + timedelta(days=_INVITE_TTL_DAYS),
            invited_by=self.ctx.user_id,
        )
        append_audit_log(
            self.session,
            action=AuditAction.INVITATION_CREATED.value,
            organization_id=organization_id,
            actor_id=self.ctx.user_id,
            target_type="invitation",
            target_id=str(invitation.id),
        )
        try:
            get_email_adapter().send(
                to=email,
                subject="SentinelX organization invitation",
                body=f"Invitation token: {token}",
            )
        except Exception:
            pass
        return InvitationOut.model_validate(invitation)

    # -- scan policy --------------------------------------------------------------
    def get_scan_policy(self, organization_id: uuid.UUID) -> ScanPolicyOut:
        self.get(organization_id)
        policy = self.organizations.get_or_create_scan_policy(organization_id)
        return ScanPolicyOut.model_validate(policy)

    def update_scan_policy(self, organization_id: uuid.UUID, request: ScanPolicyUpdate) -> ScanPolicyOut:
        self.get(organization_id)
        require_admin_role(self.ctx.role)
        policy = self.organizations.get_or_create_scan_policy(organization_id)
        updates = request.model_dump(exclude_unset=True)
        if "allowed_modules" in updates and updates["allowed_modules"] is not None:
            from app.models.enums import MODULE_NAMES

            if set(updates["allowed_modules"]) - set(MODULE_NAMES):
                raise ValidationError("Unknown module in scan policy")
            policy.allowed_modules = updates["allowed_modules"]
        for field in ("max_scans_per_day", "max_concurrent_scans", "max_duration_seconds", "limits"):
            if field in updates and updates[field] is not None:
                setattr(policy, field, updates[field])
        policy.updated_by = self.ctx.user_id
        append_audit_log(
            self.session,
            action=AuditAction.SCAN_POLICY_UPDATED.value,
            organization_id=organization_id,
            actor_id=self.ctx.user_id,
            target_type="scan_policy",
            target_id=str(policy.id),
            details={"fields": sorted(updates.keys())},
        )
        return ScanPolicyOut.model_validate(policy)
