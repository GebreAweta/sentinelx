"""Authentication, sessions, MFA and invitation business logic."""

from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime, timedelta

import pyotp
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import set_session_tenant_context, tenant_context
from app.errors import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    NotFoundError,
    ValidationError,
)
from app.integrations.email import get_email_adapter
from app.models.auth import (
    EmailVerificationToken,
    MfaCredential,
    MfaRecoveryCode,
    PasswordResetToken,
    RefreshToken,
)
from app.models.enums import AuditAction, OrganizationRole, PlanCode
from app.models.identity import User
from app.repositories.billing import PlanRepository, SubscriptionRepository
from app.repositories.organizations import OrganizationRepository
from app.repositories.users import UserRepository
from app.schemas.auth import (
    AuthOrganization,
    AuthResponse,
    AuthUser,
    InvitationAcceptResponse,
    LoginRequest,
    MFAActivateResponse,
    MFASetupResponse,
    RegisterRequest,
)
from app.security.audit import append_audit_log
from app.security.csrf import generate_csrf_token
from app.security.encryption import decrypt_secret, encrypt_secret
from app.security.jwt import issue_access_token
from app.security.passwords import hash_password, verify_password
from app.security.rate_limit import (
    check_lockout,
    clear_lockout,
    enforce_rate_limit,
    register_failure,
)
from app.security.refresh import generate_refresh_token, hash_token

_INVITE_TTL_DAYS = 7
_EMAIL_TOKEN_TTL_HOURS = 24
_RESET_TOKEN_TTL_HOURS = 1


class AuthService:
    def __init__(self, session: Session) -> None:
        self.session = session
        self.users = UserRepository(session)
        self.organizations = OrganizationRepository(session)

    # -- helpers -----------------------------------------------------------------
    @staticmethod
    def _auth_response(user: User, role: str, organization_id: uuid.UUID, organization_name: str, slug: str) -> AuthResponse:
        return AuthResponse(
            user=AuthUser(
                id=user.id,
                email=user.email,
                full_name=user.full_name,
                email_verified_at=user.email_verified_at,
                mfa_enabled=user.mfa_enabled,
            ),
            organization=AuthOrganization(
                id=organization_id, name=organization_name, slug=slug, role=role
            ),
            csrf_token=generate_csrf_token(),
        )

    def _issue_session(self, user: User, organization_id: uuid.UUID) -> tuple[str, str]:
        access_token = issue_access_token(user.id, organization_id, user.token_version)
        refresh_token = generate_refresh_token()
        self.session.add(
            RefreshToken(
                user_id=user.id,
                token_hash=hash_token(refresh_token),
                family_id=uuid.uuid4(),
                expires_at=datetime.now(tz=UTC)
                + timedelta(days=settings.refresh_token_ttl_days),
                token_version=user.token_version,
            )
        )
        self.session.flush()
        return access_token, refresh_token

    def _require_active_user(self, user: User | None) -> User:
        if user is None or not user.is_active:
            raise AuthenticationError("Invalid credentials")
        return user

    def _mfa_credential(self, user_id: uuid.UUID) -> MfaCredential | None:
        return self.session.execute(
            select(MfaCredential).where(MfaCredential.user_id == user_id)
        ).scalar_one_or_none()

    def _verify_totp(self, secret: str, code: str) -> bool:
        return pyotp.TOTP(secret).verify(code, valid_window=1)

    def _verify_second_factor(self, user_id: uuid.UUID, code: str) -> bool:
        credential = self._mfa_credential(user_id)
        if credential is None or credential.confirmed_at is None:
            return False
        if self._verify_totp(decrypt_secret(credential.secret_encrypted), code):
            return True
        # Recovery codes are generated uppercase; accept lowercase input too.
        code_hash = hash_token(code.strip().upper())
        recovery = self.session.execute(
            select(MfaRecoveryCode).where(
                MfaRecoveryCode.user_id == user_id,
                MfaRecoveryCode.code_hash == code_hash,
                MfaRecoveryCode.used_at.is_(None),
            )
        ).scalar_one_or_none()
        if recovery is None:
            return False
        recovery.used_at = datetime.now(tz=UTC)
        self.session.flush()
        return True

    def _single_use_token(self, model: type[EmailVerificationToken] | type[PasswordResetToken], token: str) -> User:
        token_hash = hash_token(token)
        record = self.session.execute(select(model).where(model.token_hash == token_hash)).scalar_one_or_none()
        if record is None or record.used_at is not None or record.expires_at <= datetime.now(tz=UTC):
            raise ValidationError("Token is invalid or expired", code="INVALID_TOKEN")
        user = self._require_active_user(self.users.get_by_id(record.user_id))
        record.used_at = datetime.now(tz=UTC)
        return user

    # -- public flows -------------------------------------------------------------
    def register(self, request: RegisterRequest) -> tuple[AuthResponse, str, str]:
        # Registration is unauthenticated; elevate the transaction before the
        # first query so the new organization row satisfies RLS.
        set_session_tenant_context(self.session, None, is_admin=True)
        enforce_rate_limit(f"register:{request.email.lower()}", settings.auth_rate_limit, 3600)
        email = str(request.email).strip().lower()
        if self.users.get_by_email(email) is not None:
            raise ConflictError("An account with that email already exists", code="EMAIL_EXISTS")

        slug_base = "-".join(
            part for part in "".join(ch if ch.isalnum() else " " for ch in request.organization_name).lower().split()
        )[:40] or "organization"
        slug = f"{slug_base}-{secrets.token_hex(3)}"
        user = User(
            email=email,
            full_name=request.full_name.strip(),
            password_hash=hash_password(request.password),
            is_platform_admin=bool(settings.platform_admin_email and email == settings.platform_admin_email.lower()),
        )
        self.users.add(user)
        org = self.organizations.create(request.organization_name.strip(), slug)
        self.organizations.add_member(org.id, user.id, OrganizationRole.OWNER.value)
        plan_repo = PlanRepository(self.session)
        plan = plan_repo.get_by_code(PlanCode.FREE.value)
        if plan is not None:
            SubscriptionRepository(self.session, org.id).create(organization_id=org.id, plan=plan)
        self.organizations.get_or_create_scan_policy(org.id)
        verification_token = generate_refresh_token()
        self.session.add(
            EmailVerificationToken(
                user_id=user.id,
                token_hash=hash_token(verification_token),
                expires_at=datetime.now(tz=UTC)
                + timedelta(hours=_EMAIL_TOKEN_TTL_HOURS),
            )
        )
        self.session.flush()
        append_audit_log(
            self.session,
            action=AuditAction.USER_REGISTERED.value,
            organization_id=org.id,
            actor_id=user.id,
            target_type="user",
            target_id=str(user.id),
            details={"organization_id": str(org.id)},
        )
        append_audit_log(
            self.session,
            action=AuditAction.ORGANIZATION_CREATED.value,
            organization_id=org.id,
            actor_id=user.id,
            target_type="organization",
            target_id=str(org.id),
        )
        set_session_tenant_context(self.session, org.id)
        access, refresh = self._issue_session(user, org.id)
        try:
            get_email_adapter().send(
                to=email,
                subject="Verify your SentinelX email",
                body=f"Verification token: {verification_token}",
            )
        except Exception:  # delivery failures must not roll back account creation
            pass
        return (
            self._auth_response(user, OrganizationRole.OWNER.value, org.id, org.name, org.slug),
            access,
            refresh,
        )

    def login(self, request: LoginRequest, *, client_ip: str | None = None) -> tuple[AuthResponse, str, str]:
        enforce_rate_limit(f"login:ip:{client_ip or 'unknown'}", settings.auth_rate_limit, 300)
        email = str(request.email).strip().lower()
        check_lockout(email)
        user = self.users.get_by_email(email)
        if user is None or not verify_password(user.password_hash, request.password):
            attempt = register_failure(email)
            append_audit_log(
                self.session,
                action=AuditAction.LOGIN_FAILED.value,
                actor_id=user.id if user else None,
                target_type="user",
                target_id=email,
                details={"attempts": attempt},
            )
            raise AuthenticationError("Invalid credentials")
        if not user.is_active:
            raise AuthenticationError("Account is disabled")
        if user.mfa_enabled:
            if not request.mfa_code or not self._verify_second_factor(user.id, request.mfa_code):
                register_failure(email)
                raise AuthenticationError("Valid MFA code is required", code="MFA_REQUIRED")
        clear_lockout(email)
        # Membership lookup spans organizations, so it needs a privileged
        # transaction context; re-scope to the selected organization afterwards.
        set_session_tenant_context(self.session, None, is_admin=True)
        membership = self.users.active_membership(user.id)
        if membership is None:
            raise AuthorizationError("Account has no active organization membership", code="NO_MEMBERSHIP")
        org = self.organizations.require(membership.organization_id)
        set_session_tenant_context(self.session, org.id)
        user.last_login_at = datetime.now(tz=UTC)
        user.failed_login_attempts = 0
        user.locked_until = None
        self.session.flush()
        append_audit_log(
            self.session,
            action=AuditAction.USER_LOGGED_IN.value,
            organization_id=org.id,
            actor_id=user.id,
            target_type="user",
            target_id=str(user.id),
        )
        access, refresh = self._issue_session(user, org.id)
        return (
            self._auth_response(user, membership.role, org.id, org.name, org.slug),
            access,
            refresh,
        )

    def logout(self, user_id: uuid.UUID, refresh_token: str | None, *, organization_id: uuid.UUID | None = None) -> None:
        if refresh_token:
            token_hash = hash_token(refresh_token)
            record = self.session.execute(
                select(RefreshToken).where(RefreshToken.token_hash == token_hash)
            ).scalar_one_or_none()
            if record is not None and record.user_id == user_id and record.revoked_at is None:
                record.revoked_at = datetime.now(tz=UTC)
                record.revoked_reason = "logout"
        set_session_tenant_context(self.session, organization_id, is_admin=organization_id is None)
        append_audit_log(
            self.session,
            action=AuditAction.USER_LOGGED_OUT.value,
            organization_id=organization_id,
            actor_id=user_id,
            target_type="user",
            target_id=str(user_id),
        )

    def refresh(self, refresh_token: str | None) -> tuple[AuthResponse, str, str]:
        if not refresh_token:
            raise AuthenticationError("Refresh token is required", code="REFRESH_REQUIRED")
        token_hash = hash_token(refresh_token)
        set_session_tenant_context(self.session, None, is_admin=True)
        record = self.session.execute(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash).with_for_update()
        ).scalar_one_or_none()
        if record is None:
            raise AuthenticationError("Invalid refresh token", code="INVALID_REFRESH_TOKEN")
        user = self.users.get_by_id(record.user_id)
        if user is None or not user.is_active:
            raise AuthenticationError("Invalid refresh token", code="INVALID_REFRESH_TOKEN")
        if record.revoked_at is not None:
            # Reuse detection: revoke the entire family and all sessions.
            family = self.session.execute(
                select(RefreshToken).where(
                    RefreshToken.family_id == record.family_id, RefreshToken.revoked_at.is_(None)
                )
            ).scalars().all()
            for item in family:
                item.revoked_at = datetime.now(tz=UTC)
                item.revoked_reason = "reuse_detected"
            user.token_version += 1
            self.session.flush()
            append_audit_log(
                self.session,
                action=AuditAction.TOKEN_REUSE_DETECTED.value,
                organization_id=None,
                actor_id=user.id,
                target_type="refresh_token",
                target_id=str(record.id),
            )
            raise AuthenticationError("Refresh token reuse detected", code="REFRESH_REUSE_DETECTED")
        if record.expires_at <= datetime.now(tz=UTC):
            raise AuthenticationError("Refresh token expired", code="REFRESH_EXPIRED")
        if record.token_version != user.token_version:
            raise AuthenticationError("Session has been revoked", code="SESSION_REVOKED")

        membership = self.users.active_membership(user.id)
        if membership is None:
            raise AuthorizationError("Account has no active organization membership", code="NO_MEMBERSHIP")
        org = self.organizations.require(membership.organization_id)
        set_session_tenant_context(self.session, org.id)

        new_token = generate_refresh_token()
        replacement = RefreshToken(
            user_id=user.id,
            token_hash=hash_token(new_token),
            family_id=record.family_id,
            expires_at=datetime.now(tz=UTC) + timedelta(days=settings.refresh_token_ttl_days),
            token_version=user.token_version,
        )
        self.session.add(replacement)
        self.session.flush()
        record.revoked_at = datetime.now(tz=UTC)
        record.revoked_reason = "rotated"
        record.replaced_by = replacement.id
        access = issue_access_token(user.id, org.id, user.token_version)
        append_audit_log(
            self.session,
            action=AuditAction.TOKEN_REFRESHED.value,
            organization_id=org.id,
            actor_id=user.id,
            target_type="refresh_token",
            target_id=str(record.id),
        )
        return (
            self._auth_response(user, membership.role, org.id, org.name, org.slug),
            access,
            new_token,
        )

    def forgot_password(self, email: str) -> None:
        user = self.users.get_by_email(email.strip().lower())
        if user is None:
            return  # no user enumeration
        token = generate_refresh_token()
        self.session.add(
            PasswordResetToken(
                user_id=user.id,
                token_hash=hash_token(token),
                expires_at=datetime.now(tz=UTC) + timedelta(hours=_RESET_TOKEN_TTL_HOURS),
            )
        )
        self.session.flush()
        try:
            get_email_adapter().send(
                to=user.email,
                subject="Reset your SentinelX password",
                body=f"Password reset token: {token}",
            )
        except Exception:
            pass

    def reset_password(self, token: str, new_password: str) -> None:
        record = self.session.execute(
            select(PasswordResetToken).where(PasswordResetToken.token_hash == hash_token(token))
        ).scalar_one_or_none()
        if (
            record is None
            or record.used_at is not None
            or record.expires_at <= datetime.now(tz=UTC)
        ):
            raise ValidationError("Token is invalid or expired", code="INVALID_TOKEN")
        user = self._require_active_user(self.users.get_by_id(record.user_id))
        user.password_hash = hash_password(new_password)
        user.token_version += 1
        record.used_at = datetime.now(tz=UTC)
        self.session.execute(
            select(RefreshToken).where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))
        )
        for refresh in self.session.scalars(
            select(RefreshToken).where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))
        ).all():
            refresh.revoked_at = datetime.now(tz=UTC)
            refresh.revoked_reason = "password_reset"
        append_audit_log(
            self.session,
            action=AuditAction.PASSWORD_RESET.value,
            actor_id=user.id,
            target_type="user",
            target_id=str(user.id),
        )

    def verify_email(self, token: str) -> None:
        user = self._single_use_token(EmailVerificationToken, token)
        user.email_verified_at = datetime.now(tz=UTC)
        append_audit_log(
            self.session,
            action=AuditAction.EMAIL_VERIFIED.value,
            actor_id=user.id,
            target_type="user",
            target_id=str(user.id),
        )

    # -- MFA ----------------------------------------------------------------------
    def mfa_setup(self, user_id: uuid.UUID, organization_id: uuid.UUID) -> MFASetupResponse:
        enforce_rate_limit(f"mfa:setup:{user_id}", 10, 3600)
        secret = pyotp.random_base32()
        credential = self._mfa_credential(user_id)
        if credential is None:
            credential = MfaCredential(user_id=user_id, secret_encrypted=encrypt_secret(secret))
            self.session.add(credential)
        else:
            credential.secret_encrypted = encrypt_secret(secret)
            credential.confirmed_at = None
        self.session.flush()
        with tenant_context(organization_id):
            append_audit_log(
                self.session,
                action="MFA_SETUP_INITIATED",
                organization_id=organization_id,
                actor_id=user_id,
                target_type="user",
                target_id=str(user_id),
            )
        return MFASetupResponse(
            secret=secret,
            otpauth_uri=pyotp.TOTP(secret).provisioning_uri(
                name=self.users.get_by_id(user_id).email, issuer_name="SentinelX"
            ),
        )

    def mfa_activate(self, user_id: uuid.UUID, organization_id: uuid.UUID, code: str) -> MFAActivateResponse:
        enforce_rate_limit(f"mfa:activate:{user_id}", 10, 300)
        credential = self._mfa_credential(user_id)
        if credential is None or credential.confirmed_at is not None:
            raise ValidationError("No pending MFA setup", code="MFA_SETUP_REQUIRED")
        if not self._verify_totp(decrypt_secret(credential.secret_encrypted), code):
            raise AuthenticationError("Invalid MFA code", code="INVALID_MFA_CODE")
        credential.confirmed_at = datetime.now(tz=UTC)
        user = self._require_active_user(self.users.get_by_id(user_id))
        user.mfa_enabled = True
        user.token_version += 1
        codes = [f"{secrets.token_hex(4)}-{secrets.token_hex(4)}".upper() for _ in range(8)]
        for code_value in codes:
            self.session.add(MfaRecoveryCode(user_id=user_id, code_hash=hash_token(code_value)))
        with tenant_context(organization_id):
            append_audit_log(
                self.session,
                action=AuditAction.MFA_ENABLED.value,
                organization_id=organization_id,
                actor_id=user_id,
                target_type="user",
                target_id=str(user_id),
            )
        return MFAActivateResponse(recovery_codes=codes)

    def mfa_disable(self, user_id: uuid.UUID, organization_id: uuid.UUID, password: str, code: str) -> None:
        user = self._require_active_user(self.users.get_by_id(user_id))
        if not verify_password(user.password_hash, password):
            raise AuthenticationError("Invalid password")
        enforce_rate_limit(f"mfa:disable:{user_id}", 10, 300)
        if not self._verify_second_factor(user_id, code):
            raise AuthenticationError("Invalid MFA code", code="INVALID_MFA_CODE")
        credential = self._mfa_credential(user_id)
        if credential is not None:
            self.session.delete(credential)
        for recovery in self.session.scalars(
            select(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user_id)
        ).all():
            self.session.delete(recovery)
        user.mfa_enabled = False
        user.token_version += 1
        with tenant_context(organization_id):
            append_audit_log(
                self.session,
                action=AuditAction.MFA_DISABLED.value,
                organization_id=organization_id,
                actor_id=user_id,
                target_type="user",
                target_id=str(user_id),
            )

    def accept_invitation(self, token: str, user_id: uuid.UUID) -> InvitationAcceptResponse:
        info = self.organizations.lookup_invitation(hash_token(token))
        if info is None:
            raise NotFoundError("Invitation not found")
        org_id = uuid.UUID(str(info["organization_id"]))
        if info["accepted_at"] or info["revoked_at"]:
            raise ConflictError("Invitation is no longer valid", code="INVITATION_USED")
        if datetime.fromisoformat(str(info["expires_at"])) <= datetime.now(tz=UTC):
            raise ValidationError("Invitation has expired", code="INVITATION_EXPIRED")
        user = self._require_active_user(self.users.get_by_id(user_id))
        if str(info["email"]).lower() != user.email.lower():
            raise AuthorizationError("Invitation was issued for a different email")
        with tenant_context(org_id):
            invitation = self.organizations.get_invitation(uuid.UUID(str(info["id"])))
            if invitation is None:
                raise NotFoundError("Invitation not found")
            existing = self.organizations.get_member(user_id, org_id)
            if existing is None:
                self.organizations.add_member(org_id, user_id, str(info["role"]))
            else:
                existing.role = str(info["role"])
                existing.is_active = True
            invitation.accepted_at = datetime.now(tz=UTC)
            self.session.flush()
            org = self.organizations.require(org_id)
            append_audit_log(
                self.session,
                action=AuditAction.INVITATION_ACCEPTED.value,
                organization_id=org_id,
                actor_id=user_id,
                target_type="invitation",
                target_id=str(invitation.id),
            )
        return InvitationAcceptResponse(
            organization_id=org_id,
            organization_name=org.name,
            role=str(info["role"]),
            csrf_token=generate_csrf_token(),
        )

    def rotate_after_membership_change(self, user_id: uuid.UUID, organization_id: uuid.UUID) -> str:
        """Issue a fresh access token after invite acceptance/membership change."""
        user = self._require_active_user(self.users.get_by_id(user_id))
        return issue_access_token(user.id, organization_id, user.token_version)
