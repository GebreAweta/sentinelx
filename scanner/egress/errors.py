"""Errors raised by the egress boundary, with stable machine-readable codes."""

from __future__ import annotations

from scanner.errors import ScannerError


class EgressError(ScannerError):
    code = "EGRESS_DENIED"

    def __init__(self, message: str, *, code: str = "EGRESS_DENIED", status: int = 403) -> None:
        super().__init__(message, code=code)
        self.status = status
