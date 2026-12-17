"""Fixtures for the root-level, HTTP-only security harness.

These tests never import application code and never fabricate results: if the
stack is not reachable they are skipped with an explicit reason.
"""
from __future__ import annotations

import os
import warnings
from collections.abc import Iterator

import httpx
import pytest

warnings.filterwarnings("ignore", message=".*Unverified HTTPS request.*")


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "integration: requires a running SentinelX stack")
    config.addinivalue_line("markers", "gate: requires SENTINELX_GATE_URL to be configured")


@pytest.fixture(scope="session")
def base_url() -> str:
    return os.getenv("SENTINELX_BASE_URL", "http://127.0.0.1:8080").rstrip("/")


@pytest.fixture(scope="session")
def stack_http(base_url: str) -> Iterator[httpx.Client]:
    """A client for the public edge, skipped with a reason when the stack is down."""
    client = httpx.Client(
        base_url=base_url,
        timeout=httpx.Timeout(10.0),
        verify=False,  # development uses an ephemeral self-signed certificate
        follow_redirects=False,
        trust_env=False,  # ignore ambient HTTP_PROXY settings
        headers={"User-Agent": "sentinelx-security-harness/1"},
    )
    health_path = os.getenv("SENTINELX_HEALTH_PATH", "/api/health")
    try:
        response = client.get(health_path)
    except httpx.TransportError as exc:
        client.close()
        pytest.skip(
            f"SentinelX stack is not reachable at {base_url}{health_path} "
            f"({type(exc).__name__}). Set SENTINELX_BASE_URL to a running stack."
        )
    if response.status_code == 404:
        client.close()
        pytest.skip(
            f"Health endpoint {base_url}{health_path} returned 404; "
            "set SENTINELX_HEALTH_PATH to the deployed health route."
        )
    if response.status_code >= 500:
        client.close()
        pytest.skip(
            f"SentinelX stack at {base_url} reports HTTP {response.status_code} "
            "on its health endpoint; treat the stack as down."
        )
    yield client
    client.close()
