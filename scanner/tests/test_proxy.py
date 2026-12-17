"""Egress proxy safety tests: pinning, deny ranges, redirects, and caps."""

from __future__ import annotations

from typing import Any, Self

import pytest
from fastapi.testclient import TestClient

from scanner.egress import proxy
from scanner.egress.errors import EgressError
from scanner.egress.limits import ByteBudget, ConcurrencyLimiter, RateLimiter
from scanner.egress.transports import HttpResponse
from scanner.tests.conftest import make_job


@pytest.fixture
def proxy_client(monkeypatch: pytest.MonkeyPatch, approved_gate: Any) -> TestClient:
    monkeypatch.setattr(proxy, "resolve_host", lambda host: ["93.184.216.34"])
    monkeypatch.setattr(proxy, "open_http", lambda *a, **kw: HttpResponse(200, {}, b"ok"))
    proxy._LIMITERS.clear()
    return TestClient(proxy.app)


def post(client: TestClient, endpoint: str, job: dict[str, Any], **payload: Any) -> Any:
    body = {
        "target": payload.pop("target", job["target"]["value"]),
        "token": job["authorization"]["token"],
        "policy": payload.pop("policy", job["policy"]),
    }
    body.update(payload)
    return client.post(endpoint, json=body)


def test_health(proxy_client: TestClient) -> None:
    response = proxy_client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.10", "::1", "fc00::1", "::ffff:127.0.0.1"],
)
def test_private_and_metadata_dns_answers_blocked(
    proxy_client: TestClient, monkeypatch: pytest.MonkeyPatch, address: str
) -> None:
    monkeypatch.setattr(proxy, "resolve_host", lambda host: [address])
    response = post(proxy_client, "/fetch", make_job())
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "TARGET_DENIED"


@pytest.mark.parametrize("target", ["10.0.0.5", "127.0.0.1", "169.254.169.254"])
def test_private_literal_targets_blocked(proxy_client: TestClient, target: str) -> None:
    response = post(proxy_client, "/fetch", make_job(), target=target)
    assert response.status_code == 403


def test_dns_rebinding_is_blocked_by_fresh_resolution(
    proxy_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    answers = iter([["93.184.216.34"], ["127.0.0.1"]])
    monkeypatch.setattr(proxy, "resolve_host", lambda host: next(answers))
    first = post(proxy_client, "/fetch", make_job())
    second = post(proxy_client, "/fetch", make_job())
    assert first.status_code == 200
    assert second.status_code == 403
    assert second.json()["error"]["code"] == "TARGET_DENIED"


def test_pinned_ip_and_authorized_hostname_are_used(
    proxy_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: list[tuple[Any, ...]] = []

    def fake_open(*args: Any, **kwargs: Any) -> HttpResponse:
        captured.append(args)
        return HttpResponse(200, {}, b"ok")

    monkeypatch.setattr(proxy, "open_http", fake_open)
    response = post(proxy_client, "/fetch", make_job())
    assert response.status_code == 200
    pinned_ip, hostname, port, method, path = captured[0][:5]
    assert pinned_ip == "93.184.216.34"
    assert hostname == "example.com"
    assert port == 443
    assert method == "GET"
    assert path == "/"


def test_real_transport_sends_authorized_host_header_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from scanner.egress import transports

    calls: dict[str, Any] = {}

    class FakeConnection:
        def __init__(self, host: str, port: int, **kwargs: Any) -> None:
            calls["host"] = host
            calls["server_hostname"] = kwargs.get("server_hostname")
            calls["headers"] = []

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def putrequest(self, method: str, path: str, *, skip_host: bool) -> None:
            calls["skip_host"] = skip_host

        def putheader(self, name: str, value: str) -> None:
            calls["headers"].append((name, value))

        def endheaders(self) -> None:
            return None

        def close(self) -> None:
            return None

        def getresponse(self) -> Any:
            class Response:
                status = 200

                def getheaders(self) -> list[tuple[str, str]]:
                    return [("Content-Type", "text/html")]

                def read(self, amount: int) -> bytes:
                    return b""

            return Response()

    class FakeResponse:
        status = 200

        def getheaders(self) -> list[tuple[str, str]]:
            return [("Content-Type", "text/html")]

        def read(self, amount: int) -> bytes:
            return b""

    monkeypatch.setattr(transports, "_PinnedHTTPSConnection", FakeConnection)
    result = transports.open_http(
        "93.184.216.34",
        "example.com",
        443,
        "GET",
        "/",
        {},
        5.0,
        1024,
        use_tls=True,
    )
    assert result.status == 200
    assert calls["host"] == "93.184.216.34"
    assert calls["server_hostname"] == "example.com"
    assert calls["skip_host"] is True
    assert ("Host", "example.com") in calls["headers"]
    assert all(value != "93.184.216.34" for _, value in calls["headers"])


def test_redirects_are_disabled_by_default(
    proxy_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def redirect(*_: Any, **__: Any) -> HttpResponse:
        return HttpResponse(302, {"location": "https://example.com/next"}, b"")

    monkeypatch.setattr(proxy, "open_http", redirect)
    response = post(proxy_client, "/fetch", make_job())
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "REDIRECT_NOT_ALLOWED"


def test_redirect_to_unapproved_host_rejected(
    proxy_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SCAN_MAX_REDIRECTS", "2")
    job = make_job(policy={"max_redirects": 2})

    def redirect(*_: Any, **__: Any) -> HttpResponse:
        return HttpResponse(302, {"location": "https://evil.example/cookie"}, b"")

    monkeypatch.setattr(proxy, "open_http", redirect)
    response = post(proxy_client, "/fetch", job)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "REDIRECT_HOST_NOT_AUTHORIZED"


def test_redirect_to_metadata_ip_rejected(
    proxy_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SCAN_MAX_REDIRECTS", "2")
    job = make_job(policy={"max_redirects": 2})

    def redirect(*_: Any, **__: Any) -> HttpResponse:
        return HttpResponse(302, {"location": "http://169.254.169.254/latest/meta-data"}, b"")

    monkeypatch.setattr(proxy, "open_http", redirect)
    response = post(proxy_client, "/fetch", job)
    assert response.status_code == 403


def test_approved_same_host_redirect_is_revalidated_and_repinned(
    proxy_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SCAN_MAX_REDIRECTS", "2")
    job = make_job(policy={"max_redirects": 2})
    addresses = iter([["93.184.216.34"], ["93.184.216.34"]])
    monkeypatch.setattr(proxy, "resolve_host", lambda host: next(addresses))
    calls: list[tuple[Any, ...]] = []

    def fake_open(*args: Any, **kwargs: Any) -> HttpResponse:
        calls.append(args)
        if len(calls) == 1:
            return HttpResponse(301, {"location": "/next"}, b"")
        return HttpResponse(200, {}, b"ok")

    monkeypatch.setattr(proxy, "open_http", fake_open)
    response = post(proxy_client, "/fetch", job)
    assert response.status_code == 200
    assert response.json()["redirects"] == 1
    assert len(calls) == 2
    assert all(call[0] == "93.184.216.34" for call in calls)


def test_response_size_cap_enforced(proxy_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    job = make_job(policy={"max_response_bytes": 128})
    monkeypatch.setattr(proxy, "open_http", lambda *a, **k: HttpResponse(200, {}, b"x" * 4096))
    response = post(proxy_client, "/fetch", job)
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "RESPONSE_TOO_LARGE"


def test_rate_limit_enforced(monkeypatch: pytest.MonkeyPatch, approved_gate: Any) -> None:
    monkeypatch.setattr(proxy, "resolve_host", lambda host: ["93.184.216.34"])
    monkeypatch.setattr(proxy, "open_http", lambda *a, **k: HttpResponse(200, {}, b"ok"))
    proxy._LIMITERS.clear()
    client = TestClient(proxy.app)
    job = make_job(policy={"http_rate_limit_per_second": 1})
    assert post(client, "/fetch", job).status_code == 200
    response = post(client, "/fetch", job)
    assert response.status_code == 429
    assert response.json()["error"]["code"] == "RATE_LIMITED"


def test_concurrency_limiter_is_a_hard_cap() -> None:
    limiter = ConcurrencyLimiter(1)
    with limiter.acquire():
        with pytest.raises(EgressError) as exc, limiter.acquire():
            pass
        assert exc.value.code == "CONCURRENCY_LIMITED"  # type: ignore[attr-defined]
    with limiter.acquire():
        pass


def test_rate_limiter_and_byte_budget() -> None:
    clock_values = iter([0.0, 0.1, 0.2])
    limiter = RateLimiter(2, 1.0, clock=lambda: next(clock_values))
    limiter.check()
    limiter.check()
    with pytest.raises(EgressError):
        limiter.check()
    budget = ByteBudget(10)
    budget.consume(10)
    with pytest.raises(EgressError):
        budget.consume(1)


@pytest.mark.parametrize(
    "payload",
    [
        {"target": "https://example.com/path"},
        {"target": "example.com;cat /etc/passwd"},
        {"target": "example.com/"},
        {"target": "example.com:443"},
        {"target": "metadata.google.internal"},
        {"path": "//evil.example"},
        {"path": "/../etc/passwd"},
        {"path": "/x\r\nHost: evil.example"},
        {"method": "POST"},
        {"policy": {"max_response_bytes": -1}},
        {"policy": {"nmap_profile": "aggressive"}},
        {"token": "garbage"},
    ],
)
def test_malformed_proxy_inputs_rejected(
    proxy_client: TestClient, payload: dict[str, Any]
) -> None:
    response = post(proxy_client, "/fetch", make_job(), **payload)
    assert response.status_code in (403, 422)


def test_dns_endpoint_only_allows_authorized_names(proxy_client: TestClient) -> None:
    job = make_job(policy={"modules": ["dns"]})
    assert (
        post(
            proxy_client,
            "/dns",
            job,
            names=["example.com", "_dmarc.example.com"],
            types=["TXT", "DNSKEY"],
        ).status_code
        == 200
    )
    rejected = post(proxy_client, "/dns", job, names=["evil.example"], types=["TXT"])
    assert rejected.status_code == 403
    unsupported = post(proxy_client, "/dns", job, names=["example.com"], types=["ANY"])
    assert unsupported.status_code == 403


def test_tls_port_allowlist(proxy_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(proxy, "probe_tls", lambda *a, **k: {"https_available": True})
    job = make_job(policy={"modules": ["tls"]})
    assert post(proxy_client, "/tls", job, port=443).status_code == 200
    assert post(proxy_client, "/tls", job, port=22).status_code == 403


def test_nmap_endpoint_uses_pinned_ip(proxy_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[Any] = []
    monkeypatch.setattr(proxy, "run_nmap", lambda target, **kw: calls.append((target, kw)) or {"status": "ok", "ports": []})
    job = make_job(policy={"modules": ["network"]})
    assert post(proxy_client, "/nmap", job).status_code == 200
    assert calls[0][0] == "93.184.216.34"


def test_zap_disabled_returns_clean_skip(proxy_client: TestClient) -> None:
    job = make_job(policy={"modules": ["web"]})
    response = post(proxy_client, "/zap", job)
    assert response.status_code == 503
    assert response.json()["skipped"] is True
    assert "disabled" in response.json()["reason"]
