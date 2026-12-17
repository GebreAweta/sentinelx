"""Live HTTP assertions that one tenant cannot read or mutate another's assets."""
from __future__ import annotations

from contextlib import ExitStack

import httpx
import pytest

from tests.helpers import api, csrf_headers, new_client, register, response_id, unique_value

pytestmark = pytest.mark.integration


def _create_asset(client: httpx.Client, value: str) -> str:
    response = client.post(
        api("/assets"),
        json={"type": "domain", "value": value},
        headers={**csrf_headers(client), "Accept": "application/json"},
    )
    assert response.status_code in (200, 201), (
        f"asset creation precondition failed with HTTP {response.status_code}; "
        "tenant isolation cannot be asserted without an asset"
    )
    asset_id = response_id(response)
    assert asset_id, "asset creation response did not include an id"
    return asset_id


def test_cross_tenant_asset_read_and_delete_denied(stack_http: httpx.Client, base_url: str) -> None:
    del stack_http  # fixture only guarantees the stack is reachable
    with ExitStack() as stack:
        tenant_a = stack.enter_context(new_client(base_url))
        tenant_b = stack.enter_context(new_client(base_url))

        assert register(tenant_a).status_code in (200, 201), "tenant A registration failed"
        assert register(tenant_b).status_code in (200, 201), "tenant B registration failed"

        asset_id = _create_asset(tenant_a, f"{unique_value('tenant-a')}.example.com")

        own = tenant_a.get(api(f"/assets/{asset_id}"))
        assert own.status_code == 200, "owner cannot read its own asset; test precondition failed"

        cross = tenant_b.get(api(f"/assets/{asset_id}"))
        assert cross.status_code in (401, 403, 404), (
            f"cross-tenant asset read returned HTTP {cross.status_code}"
        )

        listing = tenant_b.get(api("/assets"))
        assert listing.status_code == 200, f"tenant B asset listing returned HTTP {listing.status_code}"
        assert asset_id not in listing.text, "tenant B's asset list references tenant A's asset id"

        deletion = tenant_b.delete(api(f"/assets/{asset_id}"), headers=csrf_headers(tenant_b))
        assert deletion.status_code in (401, 403, 404, 409), (
            f"cross-tenant asset deletion returned HTTP {deletion.status_code}"
        )
        assert tenant_a.get(api(f"/assets/{asset_id}")).status_code == 200, (
            "cross-tenant deletion modified the owner's asset"
        )
