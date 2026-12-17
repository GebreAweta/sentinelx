"""Adapter behavior and safety: fixed Nmap profile, passive ZAP, honest findings."""

from __future__ import annotations

import subprocess
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from scanner.adapters.network import NMAP_EXECUTABLE, NMAP_PROFILE, NetworkAdapter, run_nmap
from scanner.api import execute_scan
from scanner.egress.errors import EgressError
from scanner.errors import AuthorizationError
from scanner.tests.conftest import FakeProxy, iso, make_job

_OUTPUT = "80/tcp open  http    Apache httpd 2.4.57\n443/tcp open  https   nginx\n"


def test_nmap_uses_fixed_executable_argument_array_and_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured["args"] = args
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(args, 0, _OUTPUT, "")

    monkeypatch.setattr("scanner.adapters.network.subprocess.run", fake_run)
    result = run_nmap("93.184.216.34", ports=[80], timeout=999)
    assert captured["args"] == [NMAP_EXECUTABLE, *NMAP_PROFILE, "93.184.216.34"]
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["timeout"] <= 60
    assert captured["kwargs"]["capture_output"] is True
    assert "-A" not in captured["args"]
    assert "--script" not in captured["args"]
    assert len(result["ports"]) == 1  # only approved ports are reported
    assert result["ports"][0]["port"] == 80


@pytest.mark.parametrize(
    "target",
    [
        "example.com; touch /tmp/pwned",
        "93.184.216.34 && id",
        "93.184.216.34|sh",
        "$(id)",
        "`id`",
        "93.184.216.34\n/usr/bin/id",
        "10.0.0.1",
    ],
)
def test_nmap_rejects_shell_metacharacters_and_private_targets(target: str) -> None:
    with pytest.raises(EgressError):
        run_nmap(target, ports=[80], timeout=5)


def test_http_adapter_reports_http_only_assets_without_hiding_tls_failure(
    approved_gate: Any,
) -> None:
    from scanner.adapters.base import ScanContext
    from scanner.adapters.http import HttpAdapter
    from scanner.authorization.verifier import verify_authorization

    job = make_job(policy={"modules": ["http"]})
    authorization = verify_authorization(job, now=datetime.now(UTC))
    schemes: list[str] = []

    class HttpOnlyProxy:
        def fetch(self, host: str, *, path: str, scheme: str) -> dict[str, Any]:
            del host, path
            schemes.append(scheme)
            if scheme == "https":
                raise EgressError("TLS unavailable", code="UPSTREAM_ERROR", status=502)
            return {
                "status": 200,
                "headers": {"content-type": "text/html", "server": "SimpleHTTP"},
                "cookie_flags": [],
                "bytes": 209,
                "final_url": "http://example.com/",
            }

    context = ScanContext.from_authorization(authorization, HttpOnlyProxy())
    result = HttpAdapter().run(context)

    assert schemes == ["https", "http"]
    assert result["status"] == "ok"
    assert result["data"]["scheme"] == "http"
    assert result["data"]["https_available"] is False
    assert result["data"]["status"] == 200
    assert any(finding["rule_id"] == "HTTP_HTTPS_UNAVAILABLE" for finding in result["findings"])


def test_nmap_never_receives_untrusted_arguments_from_proxy(
    monkeypatch: pytest.MonkeyPatch, approved_gate: Any
) -> None:
    from fastapi.testclient import TestClient

    from scanner.egress import proxy

    monkeypatch.setattr(proxy, "resolve_host", lambda host: ["93.184.216.34"])
    monkeypatch.setattr(proxy, "run_nmap", run_nmap)

    def forbidden_run(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("subprocess must not run for a malformed target")

    monkeypatch.setattr("scanner.adapters.network.subprocess.run", forbidden_run)
    client = TestClient(proxy.app)
    job = make_job(policy={"modules": ["network"]})
    response = client.post(
        "/nmap",
        json={
            "target": "example.com; touch /tmp/pwned",
            "token": job["authorization"]["token"],
            "policy": job["policy"],
        },
    )
    assert response.status_code == 403


def test_network_adapter_reports_no_findings_without_open_ports(
    monkeypatch: pytest.MonkeyPatch, approved_gate: Any, fake_proxy: FakeProxy, proxy_client: Any
) -> None:
    result = execute_scan(make_job(policy={"modules": ["network"]}))
    network = next(item for item in result["module_results"] if item["module"] == "network")
    assert network["status"] == "ok"
    assert network["findings"] == []


@pytest.mark.parametrize(
    "zap_enabled,env_enabled,expected",
    [(False, False, "disabled"), (True, False, "disabled")],
)
def test_zap_skips_cleanly(
    zap_enabled: bool,
    env_enabled: bool,
    expected: str,
    monkeypatch: pytest.MonkeyPatch,
    approved_gate: Any,
    fake_proxy: FakeProxy,
    proxy_client: Any,
) -> None:
    if env_enabled:
        monkeypatch.setenv("ZAP_ENABLED", "true")
    job = make_job(policy={"modules": ["web"], "zap_enabled": zap_enabled})
    result = execute_scan(job)
    web = next(item for item in result["module_results"] if item["module"] == "web")
    assert web["status"] == "skipped"
    assert expected in web["data"]["reason"].lower()
    assert web["findings"] == []
    assert all(call[0] != "/zap" for call in fake_proxy.calls)


def test_zap_enabled_without_url_skips_with_reason(
    monkeypatch: pytest.MonkeyPatch,
    approved_gate: Any,
    fake_proxy: FakeProxy,
    proxy_client: Any,
) -> None:
    monkeypatch.setenv("ZAP_ENABLED", "true")
    job = make_job(policy={"modules": ["web"], "zap_enabled": True})
    result = execute_scan(job)
    web = next(item for item in result["module_results"] if item["module"] == "web")
    assert web["status"] == "skipped"
    assert "SCANNER_ZAP_URL" in web["data"]["reason"]
    assert web["findings"] == []


def test_zap_reports_only_actual_alerts(
    monkeypatch: pytest.MonkeyPatch,
    approved_gate: Any,
    fake_proxy: FakeProxy,
    proxy_client: Any,
) -> None:
    monkeypatch.setenv("ZAP_ENABLED", "true")
    monkeypatch.setenv("SCANNER_ZAP_URL", "http://zap.internal")
    fake_proxy.responses["/zap"] = (
        200,
        {
            "alerts": [
                {
                    "name": "X-Content-Type-Options Header Missing",
                    "risk": "Low",
                    "url": "https://example.com/",
                    "description": "Observed by ZAP passive scan.",
                    "solution": "Set nosniff.",
                    "cweid": "693",
                }
            ]
        },
    )
    job = make_job(policy={"modules": ["web"], "zap_enabled": True})
    result = execute_scan(job)
    web = next(item for item in result["module_results"] if item["module"] == "web")
    assert web["status"] == "ok"
    assert len(web["findings"]) == 1
    assert web["findings"][0]["confidence"] == "potential"
    assert web["findings"][0]["cwe"] == "CWE-693"


def test_heuristic_http_findings_are_never_confirmed(
    approved_gate: Any, fake_proxy: FakeProxy, proxy_client: Any
) -> None:
    fake_proxy.responses["/fetch"] = (
        200,
        {"status": 200, "headers": {}, "body": "", "bytes": 0, "cookie_flags": [], "requests": 1},
    )
    result = execute_scan(make_job(policy={"modules": ["http"]}))
    http = next(item for item in result["module_results"] if item["module"] == "http")
    assert http["status"] == "ok"
    assert http["findings"]
    header_findings = [item for item in http["findings"] if item["rule_id"].startswith("HTTP_")]
    assert all(item["confidence"] == "potential" for item in header_findings)


def test_expired_certificate_is_confirmed(
    approved_gate: Any, fake_proxy: FakeProxy, proxy_client: Any
) -> None:
    fake_proxy.responses["/tls"] = (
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
                "not_before": iso(datetime.now(UTC) - timedelta(days=100)),
                "not_after": iso(datetime.now(UTC) - timedelta(days=1)),
            },
        },
    )
    result = execute_scan(make_job(policy={"modules": ["tls"]}))
    tls = next(item for item in result["module_results"] if item["module"] == "tls")
    expired = [item for item in tls["findings"] if item["rule_id"] == "TLS_CERT_EXPIRED"]
    assert len(expired) == 1
    assert expired[0]["severity"] == "HIGH"
    assert expired[0]["confidence"] == "confirmed"


def test_network_adapter_with_direct_data_needs_authorization() -> None:
    from scanner.adapters.base import ScanContext

    context = ScanContext(
        job_id="",
        scan_id=None,
        organization_id="",
        asset_id="",
        grant_id=None,
        target=None,  # type: ignore[arg-type]
        scope=(),
        token="",
        claims=None,  # type: ignore[arg-type]
        policy=None,  # type: ignore[arg-type]
        deadline=datetime.now(UTC),
        authorized=False,
    )
    with pytest.raises(AuthorizationError):
        NetworkAdapter().run(context)
