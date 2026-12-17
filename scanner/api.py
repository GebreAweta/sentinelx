"""Synchronous scanner entry point defined in docs/INTERNAL_CONTRACTS.md.

No backend imports, no database access, no network access except through the
egress proxy. Safe to call directly from a Celery worker.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from scanner.adapters.base import ScanContext
from scanner.adapters.dns import DnsAdapter
from scanner.adapters.http import HttpAdapter
from scanner.adapters.network import NetworkAdapter
from scanner.adapters.posture import PostureAdapter
from scanner.adapters.tech import TechAdapter
from scanner.adapters.tls import TlsAdapter
from scanner.adapters.web import WebAdapter
from scanner.authorization.verifier import verify_authorization
from scanner.egress.client import EgressClient
from scanner.egress.errors import EgressError
from scanner.errors import AuthorizationError, ScannerError
from scanner.normalization import validate_result

_ADAPTERS = {
    "dns": DnsAdapter,
    "tls": TlsAdapter,
    "http": HttpAdapter,
    "network": NetworkAdapter,
    "web": WebAdapter,
    "tech": TechAdapter,
    "posture": PostureAdapter,
}
_MODULE_ORDER = ("dns", "tls", "http", "network", "web", "tech")


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(moment: datetime) -> str:
    return moment.isoformat().replace("+00:00", "Z")


def _empty_result(job: Any, started: datetime) -> dict[str, Any]:
    return {
        "job_id": job.get("job_id") if isinstance(job, dict) else "",
        "scan_id": job.get("scan_id") if isinstance(job, dict) else "",
        "status": "failed",
        "started_at": _iso(started),
        "finished_at": _iso(started),
        "module_results": [],
        "errors": [],
        "metrics": {"requests": 0, "bytes": 0},
    }


def execute_scan(job: dict) -> dict:
    """Run an authorized scan and return a contract-valid result dictionary."""
    started = _now()
    result = _empty_result(job, started)
    try:
        authorization = verify_authorization(job, now=started)
    except AuthorizationError:
        result["errors"].append(
            {
                "module": "authorization",
                "code": "AUTHORIZATION_DENIED",
                "message": "Scan refused: authorization verification failed.",
            }
        )
        result["finished_at"] = _iso(_now())
        validate_result(result)
        return result

    metrics = authorization.metrics
    client = EgressClient(authorization.token, authorization.policy, metrics=metrics)
    context = ScanContext.from_authorization(authorization, client)

    requested = [module for module in _MODULE_ORDER if module in authorization.policy.modules]
    if "posture" in authorization.policy.modules:
        requested.append("posture")
    else:
        # Posture is a local, deterministic roll-up and always adds value.
        requested.append("posture")

    cancelled = False
    for index, module in enumerate(requested):
        if _now() >= authorization.deadline:
            cancelled = True
            result["module_results"].append(
                {
                    "module": module,
                    "status": "skipped",
                    "data": {"skipped": True, "reason": "Scan deadline reached before module execution."},
                    "findings": [],
                }
            )
            continue
        context.cache["module_results"] = list(result["module_results"])
        try:
            module_result = _ADAPTERS[module]().run(context)
            if not isinstance(module_result, dict):
                raise ScannerError("Adapter returned an invalid result")
        except EgressError as exc:
            module_result = {
                "module": module,
                "status": "error",
                "data": {"error": {"code": exc.code, "message": exc.safe_message()}},
                "findings": [],
            }
        except Exception:  # noqa: BLE001 - adapter failures are untrusted and normalized below
            module_result = {
                "module": module,
                "status": "error",
                "data": {"error": {"code": "ADAPTER_ERROR", "message": "Module execution failed."}},
                "findings": [],
            }
        result["module_results"].append(module_result)
        if module_result.get("status") == "error":
            error_data = module_result.get("data", {}).get("error", {})
            result["errors"].append(
                {
                    "module": module,
                    "code": str(error_data.get("code", "ADAPTER_ERROR"))[:64],
                    "message": str(error_data.get("message", "Module execution failed."))[:300],
                }
            )
        del index

    result["status"] = (
        "cancelled"
        if cancelled
        else (
            "failed"
            if result["module_results"]
            and all(item.get("status") == "error" for item in result["module_results"])
            else "completed"
        )
    )
    result["metrics"] = {
        "requests": int(metrics.get("requests", 0)),
        "bytes": int(metrics.get("bytes", 0)),
    }
    result["finished_at"] = _iso(_now())
    validate_result(result)
    return result
