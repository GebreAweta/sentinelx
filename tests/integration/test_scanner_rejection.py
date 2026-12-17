"""Unverified/unauthorized scan requests must be rejected before queueing."""
from __future__ import annotations

import os
import uuid
from contextlib import ExitStack

import httpx
import pytest

from tests.helpers import api, csrf_headers, new_client, register, response_id, unique_value

pytestmark = pytest.mark.integration


def _create_asset(client: httpx.Client, value: str) -> str:
    response = client.post(
        api("/assets"),
        json={"type": "domain", "value": value},
        headers=csrf_headers(client),
    )
    assert response.status_code in (200, 201), (
        f"asset creation precondition failed with HTTP {response.status_code}"
    )
    asset_id = response_id(response)
    assert asset_id, "asset creation response did not include an id"
    return asset_id


def test_unverified_asset_scan_rejected(stack_http: httpx.Client, base_url: str) -> None:
    del stack_http
    with ExitStack() as stack:
        client = stack.enter_context(new_client(base_url))
        assert register(client).status_code in (200, 201), "registration precondition failed"
        asset_id = _create_asset(client, f"{unique_value('unverified')}.example.com")

        response = client.post(
            api("/scans"),
            json={"asset_id": asset_id, "modules": ["dns"]},
            headers=csrf_headers(client),
        )
        assert response.status_code != 202, "unverified asset was accepted for scanning"
        assert response.status_code in (400, 401, 403, 409, 422), (
            f"unverified scan request returned HTTP {response.status_code}"
        )

        unknown = client.post(
            api("/scans"),
            json={"asset_id": str(uuid.uuid4()), "modules": ["dns"]},
            headers=csrf_headers(client),
        )
        assert unknown.status_code != 202, "unknown asset was accepted for scanning"


@pytest.mark.gate
def test_authorization_gate_rejects_invalid_token() -> None:
    """Optional: exercise the internal gate when its URL is explicitly provided."""
    gate_url = os.getenv("SENTINELX_GATE_URL", "").rstrip("/")
    if not gate_url:
        pytest.skip("SENTINELX_GATE_URL is not configured; internal gate is not published")
    path = os.getenv("SENTINELX_GATE_AUTHORIZE_PATH", "/authorize")

    try:
        with httpx.Client(base_url=gate_url, timeout=httpx.Timeout(5.0), trust_env=False) as client:
            response = client.post(
                path,
                json={
                    "job_id": str(uuid.uuid4()),
                    "scan_id": str(uuid.uuid4()),
                    "organization_id": str(uuid.uuid4()),
                    "target": {"type": "domain", "value": "example.com"},
                    "authorization": {"token": "invalid-harness-token"},
                },
            )
    except httpx.TransportError as exc:
        pytest.skip(f"authorization gate not reachable at {gate_url}: {type(exc).__name__}")

    if response.status_code == 404:
        pytest.skip(
            f"gate path {path} returned 404; set SENTINELX_GATE_AUTHORIZE_PATH to the deployed route"
        )
    assert response.status_code in (401, 403, 422), (
        f"invalid gate token returned HTTP {response.status_code}"
    )
