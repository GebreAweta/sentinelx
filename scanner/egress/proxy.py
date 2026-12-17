"""FastAPI egress proxy: the only component allowed to dial a scan target.

It re-resolves DNS for every hop, pins one allowed IP, uses the authorized
hostname only for Host/SNI, and enforces rate, concurrency, redirect, timeout,
response-size, and target-scope limits independently of the worker.
"""

from __future__ import annotations

import ipaddress
import re
import threading
from datetime import UTC, datetime
from typing import Any, Literal
from urllib.parse import urljoin, urlsplit

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from scanner import config
from scanner.authorization.scope import is_approved_dns_name, normalize_target
from scanner.authorization.verifier import AuthorizationContext, verify_proxy_request
from scanner.egress import dns_guard
from scanner.egress.errors import EgressError
from scanner.egress.limits import ByteBudget, ConcurrencyLimiter, RateLimiter
from scanner.egress.transports import (
    ALLOWED_DNS_TYPES,
    HttpResponse,
)
from scanner.egress.transports import (
    open_http as _open_http,
)
from scanner.egress.transports import (
    probe_tls as _probe_tls,
)
from scanner.egress.transports import (
    query_dns_records as _query_dns_records,
)
from scanner.egress.transports import (
    zap_request as _zap_request,
)
from scanner.errors import AuthorizationError, PolicyError

app = FastAPI(
    title="SentinelX egress proxy",
    version="1.0.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

_PATH_RE = re.compile(r"^/[A-Za-z0-9\-._~/%?&=:+]*$")
_LIMITERS: dict[tuple[str, int, int], tuple[RateLimiter, ConcurrencyLimiter]] = {}
_LIMITERS_LOCK = threading.Lock()


def resolve_host(hostname: str) -> list[str]:
    """Fresh resolution. Monkeypatched in tests to simulate DNS rebinding."""
    return dns_guard.resolve_host(hostname)


def open_http(*args: Any, **kwargs: Any) -> HttpResponse:
    return _open_http(*args, **kwargs)


def probe_tls(*args: Any, **kwargs: Any) -> dict[str, Any]:
    return _probe_tls(*args, **kwargs)


def query_dns_records(*args: Any, **kwargs: Any) -> dict[str, Any]:
    return _query_dns_records(*args, **kwargs)


def zap_request(*args: Any, **kwargs: Any) -> list[dict[str, Any]]:
    return _zap_request(*args, **kwargs)


def run_nmap(*args: Any, **kwargs: Any) -> dict[str, Any]:
    from scanner.adapters.network import run_nmap as _run_nmap

    return _run_nmap(*args, **kwargs)


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------


class AuthPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str
    token: str
    policy: dict[str, Any]


class FetchRequest(AuthPayload):
    scheme: Literal["http", "https"] = "https"
    method: Literal["GET", "HEAD"] = "GET"
    path: str = "/"
    headers: dict[str, str] = Field(default_factory=dict)


class DnsRequest(AuthPayload):
    names: list[str] = Field(default_factory=list)
    types: list[str] = Field(default_factory=list)


class TlsRequest(AuthPayload):
    port: int = 443


class NmapRequest(AuthPayload):
    pass


class ZapRequest(AuthPayload):
    pass


# ---------------------------------------------------------------------------
# Error handling: stable envelopes, no tokens, paths, or stack traces
# ---------------------------------------------------------------------------


def _envelope(code: str, message: str) -> dict[str, Any]:
    return {"error": {"code": code, "message": message}}


@app.exception_handler(AuthorizationError)
async def _authorization_error(request: Request, exc: AuthorizationError) -> JSONResponse:
    del request, exc
    return JSONResponse(status_code=403, content=_envelope("AUTHORIZATION_DENIED", "Authorization refused."))


@app.exception_handler(EgressError)
async def _egress_error(request: Request, exc: EgressError) -> JSONResponse:
    del request
    return JSONResponse(status_code=exc.status, content=_envelope(exc.code, exc.safe_message()))


@app.exception_handler(PolicyError)
async def _policy_error(request: Request, exc: PolicyError) -> JSONResponse:
    del request
    return JSONResponse(status_code=403, content=_envelope("POLICY_REJECTED", exc.safe_message()))


@app.exception_handler(RequestValidationError)
async def _validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    del request, exc
    return JSONResponse(status_code=422, content=_envelope("INVALID_REQUEST", "Malformed request."))


@app.exception_handler(Exception)
async def _unexpected_error(request: Request, exc: Exception) -> JSONResponse:
    del request, exc
    return JSONResponse(status_code=500, content=_envelope("PROXY_ERROR", "Internal proxy error."))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _authorize(
    target: str,
    token: str,
    policy: dict[str, Any],
    *,
    require_exact_target: bool = True,
) -> AuthorizationContext:
    return verify_proxy_request(
        target,
        token,
        policy,
        require_exact_target=require_exact_target,
    )


def _pin(ctx: AuthorizationContext) -> str:
    """Resolve immediately before dialing and return exactly one pinned IP."""
    if ctx.target.type == "ip":
        return dns_guard.validate_literal_ip(ctx.target.value)
    return dns_guard.pin_addresses(resolve_host(ctx.target.value))


def _time_budget(ctx: AuthorizationContext) -> float:
    remaining = (ctx.deadline - datetime.now(UTC)).total_seconds()
    return max(0.1, min(float(ctx.policy.request_timeout_seconds), remaining))


def _get_limiters(ctx: AuthorizationContext) -> tuple[RateLimiter, ConcurrencyLimiter]:
    key = (ctx.job_id, ctx.policy.http_rate_limit_per_second, ctx.policy.max_concurrency)
    with _LIMITERS_LOCK:
        limiters = _LIMITERS.get(key)
        if limiters is None:
            limiters = (
                RateLimiter(ctx.policy.http_rate_limit_per_second, 1.0),
                ConcurrencyLimiter(ctx.policy.max_concurrency),
            )
            if len(_LIMITERS) >= 128:
                _LIMITERS.clear()
            _LIMITERS[key] = limiters
        return limiters


def _validate_path(path: str) -> str:
    if not isinstance(path, str) or not path or len(path) > 512 or not _PATH_RE.fullmatch(path):
        raise EgressError("Malformed request path", code="PATH_REJECTED")
    if "//" in path or "\\" in path or ".." in path:
        raise EgressError("Malformed request path", code="PATH_REJECTED")
    return path


def _host_header(host: str, port: int) -> str:
    return host if port in (80, 443) else f"{host}:{port}"


def _safe_response(resp: HttpResponse) -> dict[str, Any]:
    allowed = {
        "content-type",
        "content-length",
        "cache-control",
        "strict-transport-security",
        "content-security-policy",
        "content-security-policy-report-only",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "server",
        "x-powered-by",
        "x-frame-options",
        "location",
    }
    headers = {key: value[:1000] for key, value in resp.headers.items() if key in allowed}
    cookies: list[dict[str, Any]] = []
    for raw in resp.headers.get("set-cookie", "").split("\n"):
        if not raw.strip():
            continue
        name = raw.split("=", 1)[0].strip()[:100]
        lowered = raw.lower()
        samesite = "None"
        match = re.search(r"samesite\s*=\s*(strict|lax|none)", lowered)
        if match:
            samesite = match.group(1).capitalize()
        cookies.append(
            {
                "name": name,
                "secure": "secure" in lowered,
                "httponly": "httponly" in lowered,
                "samesite": samesite,
            }
        )
    return {
        "status": resp.status,
        "headers": headers,
        "body": resp.body[: config.HARD_BODY_CHARS].decode("utf-8", errors="replace"),
        "bytes": len(resp.body),
        "set_cookie_count": len(cookies),
        "cookie_flags": cookies,
    }


def _redirect_target(current_url: str, location: str) -> tuple[str, str, str, int]:
    if not isinstance(location, str) or len(location) > 1024 or any(ord(ch) < 32 for ch in location):
        raise EgressError("Invalid redirect location", code="REDIRECT_REJECTED")
    target = urljoin(current_url, location)
    parsed = urlsplit(target)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise EgressError("Unsupported redirect target", code="REDIRECT_HOST_NOT_AUTHORIZED")
    if parsed.port not in (None, 80, 443):
        raise EgressError("Unsupported redirect port", code="REDIRECT_REJECTED")
    if dns_guard.is_denied_hostname(parsed.hostname):
        raise EgressError("Denied redirect target", code="TARGET_DENIED")
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return parsed.scheme, parsed.hostname.lower(), _validate_path(path), parsed.port or (443 if parsed.scheme == "https" else 80)


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "egress-proxy",
        "caps": {
            "redirects": config.HARD_REDIRECTS,
            "response_bytes": config.HARD_RESPONSE_BYTES,
            "rate_per_second": config.HARD_RATE_PER_SECOND,
            "concurrency": config.HARD_CONCURRENCY,
        },
    }


@app.post("/fetch")
def fetch(request: FetchRequest) -> dict[str, Any]:
    ctx = _authorize(request.target, request.token, request.policy)
    if "http" not in ctx.policy.modules and "tech" not in ctx.policy.modules:
        raise EgressError("HTTP module is not authorized", code="MODULE_NOT_AUTHORIZED")
    path = _validate_path(request.path)
    headers = {key: value for key, value in request.headers.items() if isinstance(key, str) and isinstance(value, str)}
    rate_limiter, concurrency_limiter = _get_limiters(ctx)
    budget = ByteBudget(ctx.policy.max_response_bytes)

    scheme = request.scheme
    host = ctx.target.value
    hops = 0
    total_requests = 0
    total_bytes = 0

    while True:
        rate_limiter.check(ctx.job_id)
        # Re-resolve and pin the host for *this* hop, including redirect hops.
        hop_target = normalize_target("ip" if _is_ip(host) else "domain", host)
        pinned = (
            dns_guard.validate_literal_ip(hop_target.value)
            if hop_target.type == "ip"
            else dns_guard.pin_addresses(resolve_host(hop_target.value))
        )
        port = 443 if scheme == "https" else 80
        current_url = f"{scheme}://{_host_header(host, port)}{path}"
        with concurrency_limiter.acquire():
            response = open_http(
                pinned,
                host,
                port,
                request.method,
                path,
                headers,
                _time_budget(ctx),
                budget.remaining(),
                use_tls=scheme == "https",
            )
        budget.consume(len(response.body))
        total_requests += 1
        total_bytes += len(response.body)

        location = response.headers.get("location")
        if 300 <= response.status < 400 and location:
            if hops >= ctx.policy.max_redirects:
                raise EgressError("Redirect is not allowed", code="REDIRECT_NOT_ALLOWED")
            new_scheme, new_host, new_path, new_port = _redirect_target(current_url, location)
            if not is_approved_dns_name(new_host, ctx.target, ctx.scope):
                raise EgressError("Redirect host is not authorized", code="REDIRECT_HOST_NOT_AUTHORIZED")
            # Every hop is reauthorized and re-pinned; no arbitrary URL is dialed.
            _authorize(new_host, request.token, request.policy, require_exact_target=False)
            scheme = new_scheme
            host = normalize_target("ip" if _is_ip(new_host) else "domain", new_host).value
            path = new_path
            del new_port
            hops += 1
            continue

        payload = _safe_response(response)
        payload.update({"final_url": current_url, "redirects": hops, "requests": total_requests})
        return payload


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


@app.post("/dns")
def dns(request: DnsRequest) -> dict[str, Any]:
    ctx = _authorize(request.target, request.token, request.policy)
    if "dns" not in ctx.policy.modules:
        raise EgressError("DNS module is not authorized", code="MODULE_NOT_AUTHORIZED")
    if not request.names or len(request.names) > config.HARD_DNS_NAMES:
        raise EgressError("Invalid DNS name list", code="DNS_QUERY_REJECTED")
    if not request.types or len(request.types) > config.HARD_DNS_TYPES:
        raise EgressError("Invalid DNS type list", code="DNS_QUERY_REJECTED")
    if any(record_type not in ALLOWED_DNS_TYPES for record_type in request.types):
        raise EgressError("Unsupported DNS record type", code="RECORD_TYPE_NOT_ALLOWED")

    rate_limiter, concurrency_limiter = _get_limiters(ctx)
    records: list[dict[str, Any]] = []
    for name in request.names:
        if not is_approved_dns_name(name, ctx.target, ctx.scope):
            raise EgressError("DNS name is outside the authorized scope", code="TARGET_DENIED")
        for record_type in request.types:
            rate_limiter.check(ctx.job_id)
            with concurrency_limiter.acquire():
                result = query_dns_records(name, record_type, _time_budget(ctx))
            records.append({"name": name, "type": record_type, **result})
    return {"records": records, "requests": len(records)}


@app.post("/tls")
def tls(request: TlsRequest) -> dict[str, Any]:
    ctx = _authorize(request.target, request.token, request.policy)
    if "tls" not in ctx.policy.modules:
        raise EgressError("TLS module is not authorized", code="MODULE_NOT_AUTHORIZED")
    if request.port not in (443, 8443):
        raise EgressError("Unsupported TLS port", code="TARGET_DENIED")
    rate_limiter, concurrency_limiter = _get_limiters(ctx)
    rate_limiter.check(ctx.job_id)
    pinned = _pin(ctx)
    with concurrency_limiter.acquire():
        return probe_tls(pinned, ctx.target.value, request.port, _time_budget(ctx))


@app.post("/nmap")
def nmap(request: NmapRequest) -> dict[str, Any]:
    ctx = _authorize(request.target, request.token, request.policy)
    if "network" not in ctx.policy.modules:
        raise EgressError("Network module is not authorized", code="MODULE_NOT_AUTHORIZED")
    rate_limiter, concurrency_limiter = _get_limiters(ctx)
    rate_limiter.check(ctx.job_id)
    pinned = _pin(ctx)
    timeout = max(1.0, min(config.HARD_NMAP_TIMEOUT_SECONDS, ctx.policy.max_duration_seconds))
    with concurrency_limiter.acquire():
        return run_nmap(pinned, ports=ctx.policy.ports, timeout=timeout)


@app.post("/zap")
def zap(request: ZapRequest) -> Any:
    ctx = _authorize(request.target, request.token, request.policy)
    if "web" not in ctx.policy.modules:
        raise EgressError("Web module is not authorized", code="MODULE_NOT_AUTHORIZED")
    if not ctx.policy.zap_enabled or not config.zap_globally_enabled():
        return JSONResponse(
            status_code=503,
            content={
                "skipped": True,
                "reason": "OWASP ZAP passive scanning is disabled (ZAP_ENABLED=false or policy.zap_enabled=false).",
            },
        )
    zap_base = config.zap_url()
    if not zap_base:
        return JSONResponse(
            status_code=503,
            content={"skipped": True, "reason": "OWASP ZAP is enabled but SCANNER_ZAP_URL is not configured."},
        )
    rate_limiter, concurrency_limiter = _get_limiters(ctx)
    rate_limiter.check(ctx.job_id)
    with concurrency_limiter.acquire():
        alerts = zap_request(
            zap_base,
            ctx.target.value,
            min(config.HARD_ZAP_TIMEOUT_SECONDS, _time_budget(ctx)),
            ctx.policy.max_response_bytes,
        )
    return {"alerts": alerts}
