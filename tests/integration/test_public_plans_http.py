"""The published pricing catalog is reachable through the public edge."""
from __future__ import annotations

import httpx
import pytest

from tests.helpers import api

pytestmark = pytest.mark.integration


def test_public_plans_are_anonymous(stack_http: httpx.Client) -> None:
    response = stack_http.get(api("/public/plans"))

    assert response.status_code == 200, response.text
    payload = response.json()
    assert isinstance(payload.get("data"), list)
    assert len(payload["data"]) > 0
    for plan in payload["data"]:
        assert plan["is_active"] is True
        assert isinstance(plan["limits"], dict)
