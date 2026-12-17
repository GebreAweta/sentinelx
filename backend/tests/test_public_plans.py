"""Public plan catalog contract tests."""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.integration

PLAN_FIELDS = {"id", "code", "name", "description", "limits", "price_monthly_usd", "is_active"}


def test_public_plans_are_available_without_authentication(make_client) -> None:
    with make_client() as client:
        response = client.get("/api/v1/public/plans")

        assert response.status_code == 200, response.text
        plans = response.json()["data"]
        assert isinstance(plans, list)
        assert len(plans) > 0
        for plan in plans:
            assert set(plan) == PLAN_FIELDS
            assert plan["is_active"] is True
            assert isinstance(plan["limits"], dict)
            assert plan["price_monthly_usd"] >= 0
