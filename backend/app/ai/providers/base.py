"""Shared provider interface, retry policy, hard timeout, and host allowlist."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, ClassVar
from urllib.parse import urlsplit

import httpx

from ..config import AIConfig
from ..errors import (
    AIConfigurationError,
    AIProviderError,
    AIProviderTimeoutError,
    AISafetyError,
)

RETRYABLE_STATUSES = frozenset({408, 409, 425, 429, 500, 502, 503, 504})
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


@dataclass(frozen=True)
class CompletionRequest:
    system: str
    user: str
    max_tokens: int
    timeout_seconds: float


@dataclass(frozen=True)
class ProviderResponse:
    text: str
    input_tokens: int
    output_tokens: int
    model: str
    provider: str


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 3
    initial_backoff_seconds: float = 0.5
    max_backoff_seconds: float = 4.0
    multiplier: float = 2.0

    def __post_init__(self) -> None:
        if self.max_attempts < 1 or self.multiplier < 1:
            raise ValueError("Invalid retry policy.")
        if self.initial_backoff_seconds < 0 or self.max_backoff_seconds < 0:
            raise ValueError("Invalid retry policy.")

    def backoff_for(self, attempt: int) -> float:
        delay = self.initial_backoff_seconds * (self.multiplier ** (attempt - 1))
        return min(delay, self.max_backoff_seconds)


class Provider(ABC):
    """Provider-neutral interface; no provider may execute tools or actions."""

    name: ClassVar[str] = "none"
    model: str

    @abstractmethod
    def complete(self, request: CompletionRequest) -> ProviderResponse:
        """Return advisory text and measured token usage."""

    def close(self) -> None:
        """Release any owned resources."""


def _allowed_host(value: str | None) -> str:
    raw = (value or "").strip()
    if not raw:
        return ""
    try:
        if "://" in raw:
            return (urlsplit(raw).hostname or "").lower()
        return (urlsplit("//" + raw).hostname or "").lower()
    except ValueError:
        return ""


def _nonnegative_int(value: Any) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


class BaseHTTPProvider(Provider):
    """HTTP provider with strict egress checks, bounded retries, and a deadline."""

    def __init__(
        self,
        config: AIConfig,
        *,
        client: httpx.Client | None = None,
        retry_policy: RetryPolicy | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        allow_insecure_http: bool = False,
    ) -> None:
        self.config = config
        self.model = (config.model or "").strip()
        self._client = client or httpx.Client(
            timeout=config.timeout_seconds,
            follow_redirects=False,
            trust_env=False,
        )
        self._owns_client = client is None
        self._retry = retry_policy or RetryPolicy()
        self._sleep = sleep_fn or time.sleep
        self._allow_insecure_http = allow_insecure_http
        self._endpoint = self._build_endpoint()
        self._host, self._scheme = self._validate_endpoint()

    @abstractmethod
    def _build_endpoint(self) -> str:
        """Return the absolute HTTP endpoint for chat completions/messages."""

    @abstractmethod
    def _headers(self) -> dict[str, str]:
        """Return auth headers built from configuration only."""

    @abstractmethod
    def _build_body(self, request: CompletionRequest) -> dict[str, Any]:
        """Build a JSON body with no tools/functions and no streaming."""

    @abstractmethod
    def _parse_response(
        self, response: httpx.Response, request: CompletionRequest
    ) -> ProviderResponse:
        """Parse provider text and token usage from a successful response."""

    def _validate_endpoint(self) -> tuple[str, str]:
        parsed = urlsplit(self._endpoint)
        if parsed.username or parsed.password:
            raise AIConfigurationError("AI base URL must not contain credentials.")
        host = (parsed.hostname or "").lower()
        scheme = parsed.scheme.lower()
        if not host or scheme not in {"http", "https"}:
            raise AIConfigurationError("AI base URL is invalid.")
        if scheme == "http" and host not in _LOOPBACK_HOSTS and not self._allow_insecure_http:
            raise AIConfigurationError("AI base URL must use HTTPS.")
        configured_host = _allowed_host(self.config.allowed_host)
        if configured_host and configured_host != host:
            raise AIConfigurationError("AI base URL host is not allowed by AI_ALLOWED_HOST.")
        return host, scheme

    def _assert_same_host(self, response: httpx.Response) -> None:
        # Responses constructed without request metadata have nothing to check;
        # real httpx responses always carry the originating URL.
        for url in (getattr(response, "request", None), response.url):
            if url is None:
                continue
            parsed = urlsplit(str(url.url if hasattr(url, "url") else url))
            host = (parsed.hostname or "").lower()
            if not host:
                continue
            if host != self._host:
                raise AIProviderError("The AI provider redirected to a different host.")
            if parsed.scheme.lower() != self._scheme:
                raise AIProviderError("The AI provider changed the connection scheme.")

    def complete(self, request: CompletionRequest) -> ProviderResponse:
        """Execute one advisory request with bounded retries and a hard deadline."""
        deadline = time.monotonic() + request.timeout_seconds
        last_error: AIProviderError | None = None

        for attempt in range(1, self._retry.max_attempts + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AIProviderTimeoutError()

            try:
                response = self._client.post(
                    self._endpoint,
                    json=self._build_body(request),
                    headers=self._headers(),
                    timeout=remaining,
                )
            except httpx.TimeoutException:
                last_error = AIProviderTimeoutError()
            except httpx.TransportError:
                last_error = AIProviderError(
                    "The AI provider connection failed.", retryable=True
                )
            else:
                status = response.status_code
                if 300 <= status < 400:
                    raise AIProviderError(
                        "AI provider redirects are not allowed.", status_code=status
                    )
                self._assert_same_host(response)
                if status >= 400:
                    retryable = status in RETRYABLE_STATUSES
                    last_error = AIProviderError(
                        f"AI provider returned HTTP {status}.",
                        status_code=status,
                        retryable=retryable,
                    )
                    if not retryable:
                        raise last_error
                else:
                    try:
                        return self._parse_response(response, request)
                    except (AISafetyError, ValueError, KeyError, TypeError) as exc:
                        raise AIProviderError(
                            "The AI provider returned an invalid response."
                        ) from exc

            assert last_error is not None
            if attempt >= self._retry.max_attempts:
                raise last_error
            self._sleep(self._retry.backoff_for(attempt))

        raise last_error or AIProviderError("The AI provider request failed.")

    def close(self) -> None:
        if self._owns_client:
            self._client.close()


__all__ = [
    "BaseHTTPProvider",
    "CompletionRequest",
    "Provider",
    "ProviderResponse",
    "RetryPolicy",
    "_nonnegative_int",
]
