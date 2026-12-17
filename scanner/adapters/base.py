"""Common adapter contract and authorization guard."""

from __future__ import annotations

from dataclasses import dataclass, fields
from typing import Any

from scanner.authorization.verifier import AuthorizationContext
from scanner.errors import AdapterError, AuthorizationError
from scanner.normalization import FindingBuilder, normalize_findings


@dataclass
class ScanContext(AuthorizationContext):
    """Authorization context plus the only permitted path to targets."""

    client: Any = None

    @classmethod
    def from_authorization(cls, context: AuthorizationContext, client: Any) -> ScanContext:
        values = {field.name: getattr(context, field.name) for field in fields(context)}
        values["client"] = client
        return cls(**values)

    def require_authorized(self) -> None:
        if not self.authorized:
            raise AuthorizationError("Adapter invoked without authorization")
        self.check_deadline()
        if self.client is None:
            raise AdapterError("Adapter requires an egress proxy client")


class BaseAdapter:
    name = "base"

    def __init__(self) -> None:
        self.find = FindingBuilder(self.name)

    def run(self, context: ScanContext) -> dict[str, Any]:
        context.require_authorized()
        return self._result("ok", {}, [])

    def _result(
        self,
        status: str,
        data: dict[str, Any],
        findings: list[dict[str, Any]],
    ) -> dict[str, Any]:
        return {
            "module": self.name,
            "status": status,
            "data": data,
            "findings": normalize_findings(findings),
        }

    def _error(self, reason: str, code: str = "ADAPTER_ERROR") -> dict[str, Any]:
        return self._result("error", {"error": {"code": code, "message": reason[:300]}}, [])

    def _skipped(self, reason: str) -> dict[str, Any]:
        return self._result("skipped", {"skipped": True, "reason": reason[:500]}, [])
