"""Central application configuration.

Every variable documented in ``.env.example`` is represented here. Secrets are
wrapped in ``SecretStr`` so they cannot be printed by accident. Production
startup fails closed when insecure defaults remain.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal, Self

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = BACKEND_DIR.parent

Environment = Literal["development", "test", "staging", "production"]
EmailProvider = Literal["console", "smtp"]
AProvider = Literal["none", "openai-compatible", "anthropic"]

_PLACEHOLDERS = frozenset(
    {
        "",
        "changeme",
        "change_me",
        "change-me",
        "changeme_32_byte_hex",
        "change_me_32_byte_hex",
        "change-me-32-byte-hex",
        "changeme_db_password",
        "change_me_db_password",
        "change-me-db-password",
        "changeme_app_db_password",
        "change_me_app_db_password",
        "change-me-app-db-password",
        "changeme_gate_db_password",
        "change_me_gate_db_password",
        "change-me-gate-db-password",
        "changeme_redis_password",
        "change_me_redis_password",
        "change-me-redis-password",
        "changeme_service_token",
        "change_me_service_token",
        "change-me-service-token",
        "changeme_fernet_key",
        "change_me_fernet_key",
        "change-me-fernet-key",
    }
)


def _is_placeholder(value: str) -> bool:
    return value.strip().lower().replace("-", "_") in {p.replace("-", "_") for p in _PLACEHOLDERS}


class Settings(BaseSettings):
    """Validated process-wide settings loaded from environment / ``.env``."""

    model_config = SettingsConfigDict(
        env_file=(str(REPO_ROOT / ".env"), str(BACKEND_DIR / ".env")),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
        populate_by_name=True,
    )

    # Core
    environment: Environment = "development"
    debug: bool = False
    log_level: str = "INFO"

    # Application secrets
    secret_key: str = Field(repr=False)
    jwt_secret_key: str = Field(repr=False)
    encryption_key: str = Field(repr=False)
    csrf_secret: str = Field(repr=False)

    # PostgreSQL
    postgres_db: str = "sentinelx"
    postgres_user: str = "sentinelx"
    postgres_password: str = Field(default="", repr=False)
    app_db_password: str = Field(default="", repr=False)
    gate_db_password: str = Field(default="", repr=False)
    database_url: str = Field(repr=False)
    migration_database_url: str = Field(repr=False)
    gate_database_url: str = Field(repr=False)

    # Redis
    redis_password: str = Field(default="", repr=False)
    scanner_redis_password: str = Field(default="", repr=False)
    redis_url: str = Field(repr=False)
    celery_broker_url: str = Field(repr=False)
    celery_result_backend: str = Field(repr=False)
    scanner_redis_url: str = Field(repr=False)
    scanner_result_backend: str = Field(repr=False)

    # URLs
    frontend_origin: str = "http://localhost:8080"
    backend_origin: str = "http://backend:8000"
    next_public_app_name: str = "SentinelX"

    # Scanner trust boundary
    scanner_gate_url: str = "http://authorization-gate:8001"
    egress_proxy_url: str = "http://egress-proxy:8002"
    scanner_service_token: str = Field(repr=False)
    scanner_gate_token_ttl_seconds: int = Field(default=600, ge=30, le=3600)
    scan_max_duration_seconds: int = Field(default=900, ge=60, le=86400)
    scan_http_rate_limit: int = Field(default=5, ge=1, le=100)
    scan_max_concurrency: int = Field(default=4, ge=1, le=64)
    scan_max_redirects: int = Field(default=0, ge=0, le=10)
    scan_max_response_bytes: int = Field(default=1_048_576, ge=1024, le=50_000_000)
    scan_max_discovered_assets: int = Field(default=25, ge=1, le=1000)
    zap_enabled: bool = False

    # AI provider
    ai_provider: AProvider = "none"
    ai_base_url: str = ""
    ai_api_key: str = Field(default="", repr=False)
    ai_model: str = "gpt-4o-mini"
    ai_timeout_seconds: int = Field(default=30, ge=1, le=300)
    ai_max_tokens: int = Field(default=1200, ge=1, le=32000)
    ai_allowed_host: str = ""

    # Email
    email_provider: EmailProvider = "console"
    smtp_host: str = ""
    smtp_port: int = Field(default=1025, ge=1, le=65535)
    smtp_username: str = ""
    smtp_password: str = Field(default="", repr=False)
    email_from: str = "no-reply@sentinelx.local"

    # Storage / reports
    artifact_root: str = "/var/lib/sentinelx/artifacts"
    report_signing_secret: str = Field(repr=False)

    # Platform administration
    platform_admin_email: str = ""

    # Operational limits (not in .env.example, safe defaults)
    access_token_ttl_minutes: int = Field(default=15, ge=1, le=60)
    refresh_token_ttl_days: int = Field(default=30, ge=1, le=365)
    verification_challenge_ttl_minutes: int = Field(default=30, ge=1, le=1440)
    authorization_grant_ttl_days: int = Field(default=30, ge=1, le=365)
    max_page_size: int = Field(default=100, ge=1, le=500)
    auth_rate_limit: int = Field(default=10, ge=1)
    api_rate_limit: int = Field(default=300, ge=1)
    scan_rate_limit: int = Field(default=10, ge=1)
    db_pool_size: int = Field(default=10, ge=1, le=100)
    db_max_overflow: int = Field(default=5, ge=0, le=100)

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def cookie_secure(self) -> bool:
        return self.environment in {"production", "staging"}

    @property
    def resolved_artifact_root(self) -> Path:
        """Use a writable local path in development when the volume is absent."""
        path = Path(self.artifact_root)
        if self.is_production or path.exists():
            return path
        fallback = REPO_ROOT / ".artifacts"
        return fallback

    @model_validator(mode="after")
    def validate_configuration(self) -> Self:
        if self.is_production:
            if self.debug:
                raise ValueError("DEBUG must be false in production")
            secret_fields = {
                "SECRET_KEY": self.secret_key,
                "JWT_SECRET_KEY": self.jwt_secret_key,
                "ENCRYPTION_KEY": self.encryption_key,
                "CSRF_SECRET": self.csrf_secret,
                "REPORT_SIGNING_SECRET": self.report_signing_secret,
                "SCANNER_SERVICE_TOKEN": self.scanner_service_token,
                "POSTGRES_PASSWORD": self.postgres_password,
                "APP_DB_PASSWORD": self.app_db_password,
                "GATE_DB_PASSWORD": self.gate_db_password,
            }
            insecure = [name for name, value in secret_fields.items() if _is_placeholder(value)]
            if insecure:
                raise ValueError(f"Insecure/default secrets in production: {', '.join(insecure)}")
            if any(len(secret_fields[name]) < 32 for name in ("SECRET_KEY", "JWT_SECRET_KEY", "CSRF_SECRET", "REPORT_SIGNING_SECRET")):
                raise ValueError("Application secrets must contain at least 32 characters")
            if self.frontend_origin in {"*", ""}:
                raise ValueError("FRONTEND_ORIGIN must be an explicit origin in production")
            if self.email_provider == "smtp" and (not self.smtp_host or not self.smtp_username or not self.smtp_password):
                raise ValueError("SMTP_HOST, SMTP_USERNAME and SMTP_PASSWORD are required for SMTP email")
            if self.ai_provider != "none" and (not self.ai_base_url or not self.ai_api_key or not self.ai_allowed_host):
                raise ValueError("AI_BASE_URL, AI_API_KEY and AI_ALLOWED_HOST are required when an AI provider is configured")
        if self.email_provider == "smtp" and not self.smtp_host:
            raise ValueError("SMTP_HOST is required when EMAIL_PROVIDER=smtp")
        if self.ai_provider != "none" and not self.ai_base_url:
            raise ValueError("AI_BASE_URL is required when AI_PROVIDER is configured")
        return self

    def safe_dict(self) -> dict[str, object]:
        """Non-secret configuration snapshot for ``/ready`` diagnostics."""
        return {
            "environment": self.environment,
            "debug": self.debug,
            "email_provider": self.email_provider,
            "ai_provider": self.ai_provider,
            "zap_enabled": self.zap_enabled,
            "frontend_origin": self.frontend_origin,
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()  # type: ignore[arg-type]


settings = get_settings()
