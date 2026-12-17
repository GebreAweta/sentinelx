"""ORM metadata: importing this package registers every table."""

from app.models.ai import AIAnalysisRecord
from app.models.assets import Asset, AssetVerification, AuthorizationGrant, ScanPolicy
from app.models.auth import (
    EmailVerificationToken,
    MfaCredential,
    MfaRecoveryCode,
    PasswordResetToken,
    RefreshToken,
)
from app.models.base import Base
from app.models.billing import Plan, Subscription, UsageRecord
from app.models.enums import *  # noqa: F401,F403
from app.models.findings import RemediationAction, Vulnerability, VulnerabilityOccurrence
from app.models.identity import (
    Invitation,
    Organization,
    OrganizationMember,
    Permission,
    Role,
    RolePermission,
    User,
)
from app.models.operations import AuditLog, MonitoringRule, Notification
from app.models.reports import Report
from app.models.scans import Scan, ScanJob, ScanResult

__all__ = [
    "AIAnalysisRecord",
    "Asset",
    "AssetVerification",
    "AuditLog",
    "AuthorizationGrant",
    "Base",
    "EmailVerificationToken",
    "Invitation",
    "MfaCredential",
    "MfaRecoveryCode",
    "MonitoringRule",
    "Notification",
    "Organization",
    "OrganizationMember",
    "PasswordResetToken",
    "Permission",
    "Plan",
    "RefreshToken",
    "RemediationAction",
    "Report",
    "Role",
    "RolePermission",
    "Scan",
    "ScanJob",
    "ScanPolicy",
    "ScanResult",
    "Subscription",
    "UsageRecord",
    "User",
    "Vulnerability",
    "VulnerabilityOccurrence",
]
