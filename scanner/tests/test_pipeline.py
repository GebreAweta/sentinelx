"""End-to-end contract, policy ceilings, and isolation tests."""

from __future__ import annotations

import itertools
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from scanner import config
from scanner.api import execute_scan
from scanner.normalization import validate_result
from scanner.policies import normalize_policy
from scanner.tests.conftest import FakeProxy, make_job
from scanner.workers.worker import health_ok


def test_full_result_matches_contract(
    approved_gate: Any, fake_proxy: FakeProxy, proxy_client: Any
) -> None:
    job = make_job(
        policy={
            "modules": ["dns", "tls", "http", "network", "web", "tech", "posture"],
        }
    )
    result = execute_scan(job)
    validate_result(result)
    assert result["job_id"] == job["job_id"]
    assert result["scan_id"] == job["scan_id"]
    assert result["status"] == "completed"
    assert {item["module"] for item in result["module_results"]} == {
        "dns",
        "tls",
        "http",
        "network",
        "web",
        "tech",
        "posture",
    }
    assert result["metrics"]["requests"] >= 0
    assert result["metrics"]["bytes"] >= 0
    assert all("token" in body and "policy" in body for _, body in fake_proxy.calls)


def test_posture_rollup_is_deterministic(
    approved_gate: Any, fake_proxy: FakeProxy, proxy_client: Any
) -> None:
    result = execute_scan(make_job(policy={"modules": ["dns", "posture"]}))
    posture = next(item for item in result["module_results"] if item["module"] == "posture")
    dns = next(item for item in result["module_results"] if item["module"] == "dns")
    assert posture["status"] == "ok"
    assert 0 <= posture["data"]["score"] <= 100
    assert posture["data"]["finding_count"] == len(dns["findings"])
    assert set(posture["data"]["risk_distribution"]) == {
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "INFORMATIONAL",
    }


def test_client_policy_cannot_raise_hard_ceilings() -> None:
    policy = normalize_policy(
        {
            "modules": list(config.ALLOWED_MODULES),
            "max_duration_seconds": 10_000_000,
            "http_rate_limit_per_second": 10_000,
            "max_concurrency": 10_000,
            "max_redirects": 10_000,
            "max_response_bytes": 10_000_000_000,
            "max_discovered_assets": 10_000,
            "ports": [80, 443, 8080],
            "nmap_profile": "safe",
            "zap_enabled": True,
        }
    )
    assert policy.max_duration_seconds <= config.HARD_DURATION_SECONDS
    assert policy.http_rate_limit_per_second <= config.HARD_RATE_PER_SECOND
    assert policy.max_concurrency <= config.HARD_CONCURRENCY
    assert policy.max_redirects <= config.HARD_REDIRECTS
    assert policy.max_response_bytes <= config.HARD_RESPONSE_BYTES
    assert policy.max_discovered_assets <= config.HARD_DISCOVERED_ASSETS
    assert set(policy.ports).issubset(config.SAFE_PORTS)
    assert policy.nmap_profile == "safe"


@pytest.mark.parametrize(
    "raw",
    [
        {"ports": [22, 9999]},
        {"nmap_profile": "aggressive"},
        {"max_concurrency": 0},
        {"max_response_bytes": "1000"},
        {"modules": ["dns", "exploit"]},
        {"zap_enabled": "yes"},
        "not-a-dict",
    ],
)
def test_dangerous_or_malformed_policy_rejected(raw: Any) -> None:
    from scanner.errors import PolicyError

    with pytest.raises(PolicyError):
        normalize_policy(raw)


def test_duration_deadline_cancels_remaining_modules(
    monkeypatch: pytest.MonkeyPatch, approved_gate: Any, proxy_client: Any
) -> None:
    base = datetime.now(UTC)
    ticks = itertools.count()
    monkeypatch.setattr("scanner.api._now", lambda: base + timedelta(seconds=next(ticks) * 2))
    job = make_job(policy={"modules": ["dns", "tls", "http"], "max_duration_seconds": 1})
    result = execute_scan(job)
    assert result["status"] == "cancelled"
    assert all(item["status"] == "skipped" for item in result["module_results"])
    validate_result(result)


def test_proxy_error_becomes_module_error(
    approved_gate: Any, fake_proxy: FakeProxy, proxy_client: Any
) -> None:
    fake_proxy.responses["/dns"] = (403, {"error": {"code": "TARGET_DENIED", "message": "Denied."}})
    result = execute_scan(make_job(policy={"modules": ["dns"]}))
    dns = next(item for item in result["module_results"] if item["module"] == "dns")
    assert dns["status"] == "error"
    assert dns["findings"] == []
    assert result["errors"][0]["code"] == "TARGET_DENIED"
    validate_result(result)


@pytest.mark.parametrize("job", [{}, None, [], {"job_id": "not-a-uuid"}])
def test_malformed_jobs_fail_closed(job: Any) -> None:
    result = execute_scan(job)
    assert result["status"] == "failed"
    validate_result(result)


def test_worker_has_no_backend_or_database_imports() -> None:
    root = Path(__file__).resolve().parents[1]
    forbidden = ("from backend", "import backend", "DATABASE_URL", "psycopg", "sqlalchemy")
    for path in root.rglob("*.py"):
        if "tests" in path.parts:
            continue
        source = path.read_text(encoding="utf-8")
        for needle in forbidden:
            assert needle not in source, f"{path} must not reference {needle}"
    assert health_ok() is True
