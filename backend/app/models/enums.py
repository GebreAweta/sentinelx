"""Domain enumerations shared by models, schemas and services."""

from __future__ import annotations

from enum import StrEnum


class OrganizationRole(StrEnum):
    OWNER = "OWNER"
    ADMIN = "ADMIN"
    MEMBER = "MEMBER"
    VIEWER = "VIEWER"


class AssetType(StrEnum):
    DOMAIN = "domain"
    IP = "ip"


class VerificationMethod(StrEnum):
    DNS_TXT = "dns_txt"
    HTTP_WELL_KNOWN = "http_well_known"
    MANUAL_IP = "manual_ip"


class VerificationStatus(StrEnum):
    PENDING = "pending"
    VERIFIED = "verified"
    REVOKED = "revoked"
    EXPIRED = "expired"


class ScanStatus(StrEnum):
    PENDING = "pending"
    DISPATCHED = "dispatched"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class JobStatus(StrEnum):
    PENDING = "pending"
    DISPATCHED = "dispatched"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


class FindingConfidence(StrEnum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"


class VulnerabilityStatus(StrEnum):
    NEW = "NEW"
    CONFIRMED = "CONFIRMED"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    IN_PROGRESS = "IN_PROGRESS"
    RESOLVED = "RESOLVED"
    REOPENED = "REOPENED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class ReportType(StrEnum):
    PDF = "pdf"
    JSON = "json"
    CSV = "csv"


class ReportStatus(StrEnum):
    PENDING = "pending"
    GENERATING = "generating"
    READY = "ready"
    FAILED = "failed"


class PlanCode(StrEnum):
    FREE = "free"
    STARTER = "starter"
    TEAM = "team"
    ENTERPRISE = "enterprise"


class UsageMetric(StrEnum):
    SCANS = "scans"
    ASSETS = "assets"
    AI_ANALYSES = "ai_analyses"


class AuditAction(StrEnum):
    USER_REGISTERED = "USER_REGISTERED"
    USER_LOGGED_IN = "USER_LOGGED_IN"
    USER_LOGGED_OUT = "USER_LOGGED_OUT"
    LOGIN_FAILED = "LOGIN_FAILED"
    TOKEN_REFRESHED = "TOKEN_REFRESHED"
    TOKEN_REUSE_DETECTED = "TOKEN_REUSE_DETECTED"
    PASSWORD_RESET = "PASSWORD_RESET"
    EMAIL_VERIFIED = "EMAIL_VERIFIED"
    MFA_ENABLED = "MFA_ENABLED"
    MFA_DISABLED = "MFA_DISABLED"
    ORGANIZATION_CREATED = "ORGANIZATION_CREATED"
    ORGANIZATION_UPDATED = "ORGANIZATION_UPDATED"
    MEMBER_ADDED = "MEMBER_ADDED"
    MEMBER_REMOVED = "MEMBER_REMOVED"
    MEMBER_UPDATED = "MEMBER_UPDATED"
    INVITATION_CREATED = "INVITATION_CREATED"
    INVITATION_ACCEPTED = "INVITATION_ACCEPTED"
    ASSET_CREATED = "ASSET_CREATED"
    ASSET_DELETED = "ASSET_DELETED"
    ASSET_VERIFIED = "ASSET_VERIFIED"
    ASSET_VERIFICATION_REVOKED = "ASSET_VERIFICATION_REVOKED"
    AUTHORIZATION_REVOKED = "AUTHORIZATION_REVOKED"
    SCAN_CREATED = "SCAN_CREATED"
    SCAN_CANCELLED = "SCAN_CANCELLED"
    SCAN_COMPLETED = "SCAN_COMPLETED"
    SCAN_REJECTED = "SCAN_REJECTED"
    VULNERABILITY_UPDATED = "VULNERABILITY_UPDATED"
    REPORT_CREATED = "REPORT_CREATED"
    REPORT_DOWNLOADED = "REPORT_DOWNLOADED"
    SCAN_POLICY_UPDATED = "SCAN_POLICY_UPDATED"
    MONITORING_RULE_CREATED = "MONITORING_RULE_CREATED"
    MONITORING_RULE_UPDATED = "MONITORING_RULE_UPDATED"
    MONITORING_RULE_DELETED = "MONITORING_RULE_DELETED"
    SUBSCRIPTION_UPDATED = "SUBSCRIPTION_UPDATED"
    PLATFORM_ADMIN_PROMOTED = "PLATFORM_ADMIN_PROMOTED"
    ACCESS_DENIED = "ACCESS_DENIED"
    AI_ANALYSIS_REQUESTED = "AI_ANALYSIS_REQUESTED"


MODULE_NAMES = ("dns", "tls", "http", "network", "web", "tech")
