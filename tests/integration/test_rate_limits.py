"""Verify that repeated auth failures are throttled at the public edge."""
from __future__ import annotations

import os
from contextlib import ExitStack

import httpx
import pytest

from tests.helpers import api, new_client, unique_value

pytestmark = pytest.mark.integration


def test_login_endpoint_rate_limited(stack_http: httpx.Client, base_url: str) -> None:
    del stack_http
    attempts = int(os.getenv("SENTINELX_RATE_LIMIT_ATTEMPTS", "30"))
    email = f"{unique_value('ratelimit')}@example.com"

    with ExitStack() as stack:
        client = stack.enter_context(new_client(base_url))
        statuses: list[int] = []
        retry_after_seen = False
        for _ in range(attempts):
            response = client.post(
                api("/auth/login"),
                json={"email": email, "password": "Harness-Only-Wrong-Password"},
            )
            statuses.append(response.status_code)
            if response.status_code == 429 and response.headers.get("Retry-After"):
                retry_after_seen = True

        assert 429 in statuses, (
            f"no HTTP 429 after {attempts} auth attempts; statuses seen: "
            f"{sorted(set(statuses))}"
        )
        assert retry_after_seen, "HTTP 429 responses did not include a Retry-After header"
