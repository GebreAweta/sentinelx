"""Authorization, revocation, scope, and denied-range tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from scanner.api import execute_scan
from scanner.authorization.gate import GateClient
from scanner.authorization.tokens import build_token
from scanner.authorization.verifier import verify_authorization
from scanner.egress.dns_guard import is_denied_ip
from scanner.errors import AuthorizationError
from scanner.tests.conftest import (
    ASSET_ID,
    GRANT_ID,
    JOB_ID,
    ORG_ID,
    SCAN_ID,
    TEST_SECRET,
    TEST_SERVICE_TOKEN,
    FakeResponse,
    decode_payload,
    iso,
    make_job,
    token_payload,
)


def test_valid_job_is_authorized(approved_gate: Any) -> None:
    context = verify_authorization(make_job())
    assert context.authorized is True
    assert context.job_id == JOB_ID
    assert context.scope == ("example.com",)
    assert context.deadline > datetime.now(UTC)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda job: job["authorization"].pop("token"),
        lambda job: job["authorization"].update(token="not-a-token"),
        lambda job: job["authorization"].update(token=job["authorization"]["token"][:-2] + "AA"),
        lambda job: job["authorization"].update(grant_id="not-a-uuid"),
        lambda job: job.update(job_id="99999999-9999-4999-8999-999999999999"),
        lambda job: job["policy"].pop("max_redirects"),
        lambda job: job["target"].update(authorized_scope=[]),
        lambda job: job.update(deadline="not-a-timestamp"),
    ],
)
def test_missing_or_malformed_authorization_refused(
    mutate: Any, approved_gate: Any
) -> None:
    job = make_job()
    mutate(job)
    with pytest.raises(AuthorizationError):
        verify_authorization(job)
    result = execute_scan(job)
    assert result["status"] == "failed"
    assert result["module_results"] == []
    assert result["errors"][0]["code"] == "AUTHORIZATION_DENIED"


def test_expired_token_refused(approved_gate: Any) -> None:
    now = datetime.now(UTC)
    past = now - timedelta(minutes=2)
    claims = token_payload(
        exp=int(past.timestamp()),
        expires_at=iso(past),
    )
    job = make_job(claims=claims, authorization={"expires_at": iso(past)})
    with pytest.raises(AuthorizationError):
        verify_authorization(job)
    assert execute_scan(job)["status"] == "failed"


def test_revoked_claim_refused(approved_gate: Any) -> None:
    job = make_job(claims=token_payload(revoked=True))
    with pytest.raises(AuthorizationError):
        verify_authorization(job)


def test_gate_revocation_refused(
    monkeypatch: pytest.MonkeyPatch, approved_gate: Any
) -> None:
    from scanner.authorization import verifier

    def revoked(*_: Any, **__: Any) -> None:
        raise AuthorizationError("Grant revoked")

    monkeypatch.setattr(verifier, "check_gate_authorization", revoked)
    job = make_job()
    assert execute_scan(job)["status"] == "failed"


def test_unsigned_or_wrong_secret_token_refused(approved_gate: Any) -> None:
    payload = token_payload()
    forged = build_token(payload, "different-secret")
    job = make_job(authorization={"token": forged})
    with pytest.raises(AuthorizationError):
        verify_authorization(job)


def test_jwt_hs256_from_gate_is_accepted(approved_gate: Any) -> None:
    import base64
    import hashlib
    import hmac
    import json

    payload = token_payload()
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=")
    signing_input = header + b"." + body
    signature = base64.urlsafe_b64encode(
        hmac.new(TEST_SECRET.encode(), signing_input, hashlib.sha256).digest()
    ).rstrip(b"=")
    token = signing_input.decode() + "." + signature.decode()
    job = make_job(authorization={"token": token})
    assert verify_authorization(job).job_id == JOB_ID


def test_gate_style_jwt_with_derived_key_and_string_target(approved_gate: Any) -> None:
    import base64
    import hashlib
    import hmac
    import json

    key = hashlib.sha256(TEST_SERVICE_TOKEN.encode("utf-8")).hexdigest()
    payload = {
        "job_id": JOB_ID,
        "org": ORG_ID,
        "asset": ASSET_ID,
        "target": "example.com",
        "iat": int(datetime.now(UTC).timestamp()),
        "exp": int((datetime.now(UTC) + timedelta(minutes=10)).timestamp()),
        "aud": "scanner",
        "iss": "sentinelx-gate",
        "jti": GRANT_ID,
    }
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=")
    signing_input = header + b"." + body
    signature = base64.urlsafe_b64encode(hmac.new(key.encode(), signing_input, hashlib.sha256).digest()).rstrip(b"=")
    token = signing_input.decode() + "." + signature.decode()
    context = verify_authorization(make_job(authorization={"token": token}))
    assert context.organization_id == ORG_ID
    assert context.scope == ("example.com",)


def test_wrong_audience_refused(approved_gate: Any) -> None:
    job = make_job(claims=token_payload(aud="other-service"))
    with pytest.raises(AuthorizationError):
        verify_authorization(job)


def test_alg_none_is_rejected(approved_gate: Any) -> None:
    import base64
    import json

    header = base64.urlsafe_b64encode(json.dumps({"alg": "none"}).encode()).rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(json.dumps(token_payload()).encode()).rstrip(b"=").decode()
    job = make_job(authorization={"token": f"{header}.{body}."})
    with pytest.raises(AuthorizationError):
        verify_authorization(job)


@pytest.mark.parametrize(
    "claims",
    [
        token_payload(organization_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
        token_payload(asset_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
        token_payload(job_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
        token_payload(target={"type": "domain", "value": "example.com", "authorized_scope": ["other.com"]}),
        token_payload(target={"type": "domain", "value": "other.com", "authorized_scope": ["other.com"]}),
        token_payload(policy={"modules": ["dns"]}),
    ],
)
def test_claim_mismatch_refused(claims: dict[str, Any], approved_gate: Any) -> None:
    with pytest.raises(AuthorizationError):
        verify_authorization(make_job(claims=claims))


@pytest.mark.parametrize(
    "target",
    [
        {"type": "ip", "value": value, "authorized_scope": [value]}
        for value in (
            "10.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "224.0.0.1",
            "::1",
            "fc00::1",
            "::ffff:127.0.0.1",
        )
    ],
)
def test_private_loopback_metadata_and_reserved_targets_refused(
    target: dict[str, Any], approved_gate: Any
) -> None:
    job = make_job(
        claims=token_payload(target=target),
        target=dict(target),
    )
    with pytest.raises(AuthorizationError):
        verify_authorization(job)


def test_internal_metadata_hostname_refused(approved_gate: Any) -> None:
    target = {"type": "domain", "value": "metadata.google.internal", "authorized_scope": ["metadata.google.internal"]}
    job = make_job(claims=token_payload(target=target), target=dict(target))
    with pytest.raises(AuthorizationError):
        verify_authorization(job)


@pytest.mark.parametrize(
    "address",
    [
        "0.0.0.0",
        "10.1.2.3",
        "127.0.0.1",
        "172.16.5.4",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "2001:db8::1",
        "::ffff:8.8.8.8",
        "100.100.100.200",
    ],
)
def test_denied_range_helper(address: str) -> None:
    assert is_denied_ip(address) is True


def test_public_addresses_allowed() -> None:
    assert is_denied_ip("93.184.216.34") is False
    assert is_denied_ip("2606:4700::1111") is False


class FakeGateHttp:
    def __init__(self, payload: dict[str, Any], status: int = 200, fail: bool = False) -> None:
        self.payload = payload
        self.status = status
        self.fail = fail
        self.calls: list[dict[str, Any]] = []

    def get(self, url: str, *, params: dict[str, Any], headers: dict[str, str], timeout: float) -> FakeResponse:
        del timeout
        if self.fail:
            raise OSError("offline")
        self.calls.append({"url": url, "params": params, "headers": headers})
        return FakeResponse(self.status, self.payload)


def test_gate_client_sends_service_credential_and_checks_fields() -> None:
    http = FakeGateHttp(
        {
            "authorized": True,
            "job_id": JOB_ID,
            "organization_id": ORG_ID,
            "asset_id": ASSET_ID,
            "revoked": False,
        }
    )
    client = GateClient("http://gate.test", TEST_SERVICE_TOKEN, client=http)
    decision = client.authorize(JOB_ID, organization_id=ORG_ID, asset_id=ASSET_ID, token="t")
    assert decision.authorized and not decision.revoked
    assert http.calls[0]["url"] == "http://gate.test/internal/authorize"
    assert http.calls[0]["params"]["job_id"] == JOB_ID
    assert http.calls[0]["params"]["organization_id"] == ORG_ID
    assert http.calls[0]["params"]["asset_id"] == ASSET_ID
    assert http.calls[0]["headers"]["X-Scanner-Service-Token"] == TEST_SERVICE_TOKEN


@pytest.mark.parametrize(
    "payload,status",
    [
        ({"authorized": False, "job_id": JOB_ID}, 200),
        ({"authorized": True, "job_id": JOB_ID, "revoked": True}, 200),
        ({"authorized": True, "job_id": "bad", "organization_id": ORG_ID, "asset_id": ASSET_ID}, 200),
        ({"authorized": True, "job_id": JOB_ID, "organization_id": "bad", "asset_id": ASSET_ID}, 200),
        ({"authorized": True, "job_id": JOB_ID}, 403),
    ],
)
def test_gate_client_fails_closed(payload: dict[str, Any], status: int) -> None:
    client = GateClient("http://gate.test", TEST_SERVICE_TOKEN, client=FakeGateHttp(payload, status))
    with pytest.raises(AuthorizationError):
        client.authorize(JOB_ID, organization_id=ORG_ID, asset_id=ASSET_ID, token="t")


def test_gate_client_network_failure_fails_closed() -> None:
    client = GateClient("http://gate.test", TEST_SERVICE_TOKEN, client=FakeGateHttp({}, fail=True))
    with pytest.raises(AuthorizationError):
        client.authorize(JOB_ID, token="t")


def test_token_payload_is_job_bound() -> None:
    job = make_job()
    claims = decode_payload(job["authorization"]["token"])
    assert claims["job_id"] == JOB_ID
    assert claims["scan_id"] == SCAN_ID
    assert claims["organization_id"] == ORG_ID
    assert claims["asset_id"] == ASSET_ID
    assert claims["grant_id"] == GRANT_ID
    assert claims["target"]["authorized_scope"] == ["example.com"]
