"""Stable, non-sensitive error codes for the scanner boundary."""

from __future__ import annotations


class ScannerError(Exception):
    """Base class for errors whose message is safe to serialize to callers."""

    code = "SCANNER_ERROR"

    def __init__(self, message: str | None = None, *, code: str | None = None) -> None:
        super().__init__(message or self.code)
        if code:
            self.code = code

    def safe_message(self) -> str:
        return str(self)


class AuthorizationError(ScannerError):
    code = "AUTHORIZATION_DENIED"


class PolicyError(ScannerError):
    code = "POLICY_REJECTED"


class ScopeError(ScannerError):
    code = "TARGET_SCOPE_REJECTED"


class ContractError(ScannerError):
    code = "CONTRACT_VIOLATION"


class AdapterError(ScannerError):
    code = "ADAPTER_ERROR"
