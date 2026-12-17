"""Offline fixtures: fakes only, no external network, no database."""

from __future__ import annotations

import base64
import json
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from scanner.authorization.gate import GateDecision
from scanner.authorization.tokens import build_token
from scanner.egress.client import EgressClient

TEST_SECRET = "unit-test-hmac-secret-0123456789abcdef"
TEST_SERVICE_TOKEN = "unit-test-service-token"
JOB_ID = "11111111-1111-4111-8111-111111111111"
SCAN_ID = "22222222-2222-4222-8222-222222222222"
ORG_ID = "33333333-3333-4333-8333-333333333333"
ASSET_ID = "44444444-4444-4444-8444-444444444444"
GRANT_ID = "55555555-5555-4555-8555-555555555555"


def iso(moment: datetime) -> str:
    return moment.isoformat().replace("+00:00", "Z")


def default_policy() -> dict[str, Any]:
    return {
        "modules": ["dns", "tls", "http", "posture"],
        "max_duration_seconds": 900,
        "http_rate_limit_per_second": 5,
        "max_concurrency": 4,
        "max_redirects": 0,
        "max_response_bytes": 1024,
        "max_discovered_assets": 25,
        "ports": [80, 443],
        "nmap_profile": "safe",
        "zap_enabled": False,
    }


def token_payload(**overrides: Any) -> dict[str, Any]:
    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "v": 1,
        "typ": "scanner-authorization",
        "job_id": JOB_ID,
        "scan_id": SCAN_ID,
        "organization_id": ORG_ID,
        "asset_id": ASSET_ID,
        "grant_id": GRANT_ID,
        "target": {
            "type": "domain",
            "value": "example.com",
            "authorized_scope": ["example.com"],
        },
        "policy": default_policy(),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=10)).timestamp()),
        "expires_at": iso(now + timedelta(minutes=10)),
    }
    payload.update(overrides)
    return payload


def make_job(*, claims: dict[str, Any] | None = None, **overrides: Any) -> dict[str, Any]:
    now = datetime.now(UTC)
    payload = claims if claims is not None else token_payload()
    token = payload.get("_token") or build_token(
        {key: value for key, value in payload.items() if not key.startswith("_")},
        TEST_SECRET,
    )
    job: dict[str, Any] = {
        "job_id": JOB_ID,
        "scan_id": SCAN_ID,
        "organization_id": ORG_ID,
        "asset_id": ASSET_ID,
        "target": {
            "type": "domain",
            "value": "example.com",
            "authorized_scope": ["example.com"],
        },
        "authorization": {
            "grant_id": GRANT_ID,
            "token": token,
            "expires_at": iso(now + timedelta(minutes=10)),
        },
        "policy": default_policy(),
        "deadline": iso(now + timedelta(minutes=15)),
    }
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(job.get(key), dict):
            job[key].update(value)
        else:
            job[key] = value
    if "policy" in overrides and claims is None:
        # The gate signs the same policy it authorized; keep the fixture token in sync.
        synced = dict(payload)
        synced["policy"] = dict(job["policy"])
        job["authorization"]["token"] = build_token(synced, TEST_SECRET)
    return job


def decode_payload(token: str) -> dict[str, Any]:
    part = token.split(".")[0]
    padded = part + "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(padded.encode()))


@dataclass
class FakeResponse:
    status_code: int
    payload: dict[str, Any]

    def json(self) -> dict[str, Any]:
        return self.payload


@dataclass
class FakeProxy:
    responses: dict[str, tuple[int, dict[str, Any]]] = field(default_factory=dict)
    calls: list[tuple[str, dict[str, Any]]] = field(default_factory=list)

    def default(self, endpoint: str) -> tuple[int, dict[str, Any]]:
        if (
            endpoint == "/zap"
            and os.environ.get("ZAP_ENABLED", "false").lower() in {"1", "true", "yes", "on"}
            and not os.environ.get("SCANNER_ZAP_URL")
        ):
            return 503, {
                "skipped": True,
                "reason": "OWASP ZAP is enabled but SCANNER_ZAP_URL is not configured.",
            }
        return {
            "/dns": (200, {"records": [], "requests": 16}),
            "/tls": (
                200,
                {
                    "https_available": True,
                    "tls_version": "TLSv1.3",
                    "chain_verified": True,
                    "hostname_verified": True,
                    "chain_length": 2,
                    "certificate": {
                        "issuer": "CN=Test CA",
                        "subject": "CN=example.com",
                        "not_before": iso(datetime.now(UTC) - timedelta(days=30)),
                        "not_after": iso(datetime.now(UTC) + timedelta(days=90)),
                    },
                },
            ),
            "/fetch": (
                200,
                {
                    "status": 200,
                    "headers": {"server": "nginx", "strict-transport-security": "max-age=31536000"},
                    "body": "<html>Welcome</html>",
                    "bytes": 19,
                    "cookie_flags": [],
                    "requests": 1,
                    "final_url": "https://example.com/",
                },
            ),
            "/nmap": (200, {"status": "ok", "ports": [], "profile": "safe"}),
            "/zap": (200, {"alerts": []}),
        }.get(endpoint, (200, {}))

    def post(self, url: str, *, json: dict[str, Any] | None = None, timeout: float | None = None) -> FakeResponse:
        del timeout
        endpoint = "/" + url.rstrip("/").split("/")[-1]
        body = dict(json or {})
        self.calls.append((endpoint, body))
        assert "token" in body and "policy" in body, "every proxy call must carry authorization and policy"
        status, payload = self.responses.get(endpoint, self.default(endpoint))
        return FakeResponse(status, payload)


@pytest.fixture(autouse=True)
def scanner_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SCANNER_AUTHORIZATION_SECRET", TEST_SECRET)
    monkeypatch.setenv("SCANNER_SERVICE_TOKEN", TEST_SERVICE_TOKEN)
    monkeypatch.setenv("SCANNER_GATE_URL", "http://gate.test")
    monkeypatch.setenv("EGRESS_PROXY_URL", "http://proxy.test")
    monkeypatch.setenv("SCANNER_REDIS_URL", "redis://127.0.0.1:6379/0")
    monkeypatch.setenv("SCANNER_RESULT_BACKEND", "redis://127.0.0.1:6379/1")
    for name in ("ZAP_ENABLED", "SCAN_MAX_REDIRECTS", "SCANNER_ZAP_URL"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def approved_gate(monkeypatch: pytest.MonkeyPatch) -> Callable[..., GateDecision]:
    from scanner.authorization import verifier

    def fake(job_id: str, token: str, **kwargs: Any) -> GateDecision:
        del token
        return GateDecision(
            authorized=True,
            job_id=job_id,
            organization_id=str(kwargs.get("organization_id") or ORG_ID),
            asset_id=str(kwargs.get("asset_id") or ASSET_ID),
            target=kwargs.get("target"),
            scope=tuple(kwargs.get("scope") or ()),
            grant_id=GRANT_ID,
            revoked=False,
        )

    monkeypatch.setattr(verifier, "check_gate_authorization", fake)
    return fake


@pytest.fixture
def fake_proxy() -> FakeProxy:
    return FakeProxy()


@pytest.fixture
def proxy_client(monkeypatch: pytest.MonkeyPatch, fake_proxy: FakeProxy) -> Callable[..., EgressClient]:
    def factory(token: str, policy: Any, *, metrics: dict[str, int], **_: Any) -> EgressClient:
        return EgressClient(
            token,
            policy,
            base_url="http://proxy.test",
            http_client=fake_proxy,
            metrics=metrics,
        )

    monkeypatch.setattr("scanner.api.EgressClient", factory)
    return factory
