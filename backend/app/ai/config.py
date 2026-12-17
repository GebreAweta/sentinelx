"""Environment-driven configuration for the AI service.

Only ``AI_*`` environment variables are read. No ``.env`` file is loaded here:
deployment injects these values into the process environment. Credentials are
held as ``SecretStr`` so they cannot leak through ``repr()`` or error messages.
"""

from __future__ import annotations

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROVIDER_NONE = "none"
PROVIDER_OPENAI = "openai-compatible"
PROVIDER_ANTHROPIC = "anthropic"

_PROVIDER_ALIASES = {
    "": PROVIDER_NONE,
    "none": PROVIDER_NONE,
    "null": PROVIDER_NONE,
    "off": PROVIDER_NONE,
    "disabled": PROVIDER_NONE,
    "openai": PROVIDER_OPENAI,
    "openai_compatible": PROVIDER_OPENAI,
    "openai-compatible": PROVIDER_OPENAI,
    "anthropic": PROVIDER_ANTHROPIC,
}


def normalize_provider_name(value: str | None) -> str:
    """Canonicalize a provider name without ever inventing a provider."""
    raw = (value or "").strip().lower().replace("-", "_")
    return _PROVIDER_ALIASES.get(raw, raw.replace("_", "-"))


class AIConfig(BaseSettings):
    """Validated AI configuration derived from ``AI_*`` environment variables."""

    provider: str = PROVIDER_NONE
    base_url: str | None = None
    api_key: SecretStr | None = None
    model: str | None = None
    timeout_seconds: float = 30.0
    max_tokens: int = 1200
    allowed_host: str | None = None

    model_config = SettingsConfigDict(
        env_prefix="AI_",
        case_sensitive=False,
        extra="ignore",
        frozen=True,
    )

    @field_validator("provider", mode="before")
    @classmethod
    def _normalize_provider(cls, value: object) -> str:
        return normalize_provider_name(str(value) if value is not None else "")

    @field_validator("base_url", "model", "allowed_host", mode="before")
    @classmethod
    def _blank_to_none(cls, value: object) -> object:
        if value is None:
            return None
        text = str(value).strip()
        return text or None

    @field_validator("timeout_seconds", mode="before")
    @classmethod
    def _validate_timeout(cls, value: object) -> float:
        timeout = float(value)
        if not 0 < timeout <= 300:
            raise ValueError("AI_TIMEOUT_SECONDS must be between 0 and 300")
        return timeout

    @field_validator("max_tokens", mode="before")
    @classmethod
    def _validate_max_tokens(cls, value: object) -> int:
        max_tokens = int(value)
        if not 1 <= max_tokens <= 8192:
            raise ValueError("AI_MAX_TOKENS must be between 1 and 8192")
        return max_tokens

    @classmethod
    def from_env(cls) -> AIConfig:
        """Build configuration from the process environment only."""
        return cls()

    def api_key_value(self) -> str:
        """Return the secret only at the point of building an auth header."""
        if self.api_key is None:
            return ""
        return self.api_key.get_secret_value().strip()
