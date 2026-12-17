"""Small helpers shared by the HTTP-only security tests."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid

import httpx

API_PREFIX = "/api/v1"


def api(path: str) -> str:
    return path if path.startswith("/api/") else f"{API_PREFIX}/{path.lstrip('/')}"


def unique_value(prefix: str = "sx") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def new_client(base_url: str) -> httpx.Client:
    return httpx.Client(
        base_url=base_url,
        timeout=httpx.Timeout(10.0),
        verify=False,
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": "sentinelx-security-harness/1"},
    )


def register(client: httpx.Client, email: str | None = None) -> httpx.Response:
    email = email or f"{unique_value('user')}@example.com"
    # Mirror a real browser: obtain the double-submit CSRF cookie on a safe
    # request, then echo it back on the mutation.
    if not client.cookies.get("csrf"):
        client.get("/health")
    return client.post(
        api("/auth/register"),
        json={
            "email": email,
            "password": "Harness-Only-!" + uuid.uuid4().hex,
            "full_name": "Security Harness",
            "organization_name": unique_value("org"),
        },
        headers=csrf_headers(client),
    )


def csrf_headers(client: httpx.Client) -> dict[str, str]:
    token = client.cookies.get("csrf")
    return {"X-CSRF-Token": token} if token else {}


def response_id(response: httpx.Response) -> str | None:
    try:
        payload = response.json()
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    for key in ("id", "asset_id", "scan_id", "report_id"):
        if isinstance(payload.get(key), str):
            return payload[key]
    data = payload.get("data")
    if isinstance(data, dict):
        for key in ("id", "asset_id", "scan_id", "report_id"):
            if isinstance(data.get(key), str):
                return data[key]
    return None


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def expired_access_token() -> str:
    """A structurally valid HS256 JWT whose exp is in the past.

    It is deliberately signed with a harness-only key: a correct backend must
    reject it on signature and/or expiry. It is not a real credential.
    """
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": str(uuid.uuid4()),
        "org": str(uuid.uuid4()),
        "jti": str(uuid.uuid4()),
        "iat": now - 7200,
        "exp": now - 3600,
    }
    signing_input = ".".join(
        (
            _b64url(json.dumps(header, separators=(",", ":")).encode()),
            _b64url(json.dumps(payload, separators=(",", ":")).encode()),
        )
    ).encode("ascii")
    signature = hmac.new(b"sentinelx-harness-expired-only", signing_input, hashlib.sha256).digest()
    return f"{signing_input.decode('ascii')}.{_b64url(signature)}"
