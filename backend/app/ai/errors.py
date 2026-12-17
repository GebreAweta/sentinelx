"""Exceptions raised by the SentinelX AI service.

Error messages are intentionally generic: they never include API keys, raw
provider responses, or untrusted finding text.
"""

from __future__ import annotations


class AIError(Exception):
    """Base class for all AI service errors."""


class AIConfigurationError(AIError):
    """No usable provider configuration was found.

    The backend maps this to ``503 AI_NOT_CONFIGURED``. It must never be
    silently converted into a fabricated analysis.
    """


class AIProviderError(AIError):
    """A provider request failed or returned an unusable response."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable


class AIProviderTimeoutError(AIProviderError):
    """The provider did not respond within the configured hard timeout."""

    def __init__(self, message: str = "The AI provider request timed out.") -> None:
        super().__init__(message, retryable=True)


class AIValidationError(AIError, ValueError):
    """Provider output could not be normalized into the strict contract."""


class AISafetyError(AIError):
    """Untrusted content violated the AI safety rules."""
