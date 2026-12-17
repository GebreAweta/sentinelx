"""Report artifact authorization and expired/invalid authentication checks."""
from __future__ import annotations

from contextlib import ExitStack

import httpx
import pytest

from tests.helpers import api, expired_access_token, new_client, unique_value

pytestmark = pytest.mark.integration


def test_unauthenticated_report_download_denied(stack_http: httpx.Client, base_url: str) -> None:
    del stack_http
    with ExitStack() as stack:
        client = stack.enter_context(new_client(base_url))
        report_id = unique_value("report")
        response = client.get(api(f"/reports/{report_id}/download"))

        assert response.status_code != 200, "unauthenticated report download returned 200"
        assert response.status_code in (401, 403, 404), (
            f"unauthenticated report download returned HTTP {response.status_code}"
        )
        disposition = response.headers.get("content-disposition", "")
        assert "attachment" not in disposition.lower(), "report artifact was offered to an anonymous caller"


def test_expired_access_token_rejected(stack_http: httpx.Client, base_url: str) -> None:
    del stack_http
    with ExitStack() as stack:
        client = stack.enter_context(new_client(base_url))
        response = client.get(api("/assets"), cookies={"sid": expired_access_token()})

        assert response.status_code in (401, 403), (
            f"expired access token returned HTTP {response.status_code}"
        )
        assert response.status_code != 200, "expired access token was accepted"


def test_invalid_refresh_token_rejected(stack_http: httpx.Client, base_url: str) -> None:
    del stack_http
    with ExitStack() as stack:
        client = stack.enter_context(new_client(base_url))
        response = client.post(
            api("/auth/refresh"),
            json={},
            cookies={"refresh": "not-a-valid-refresh-token", "csrf": "harness-csrf"},
            headers={"X-CSRF-Token": "harness-csrf"},
        )
        assert response.status_code in (401, 403), (
            f"invalid refresh token returned HTTP {response.status_code}"
        )
