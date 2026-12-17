"""Passive HTTP response-header and cookie checks."""

from __future__ import annotations

import re
from typing import Any

from scanner.adapters.base import BaseAdapter, ScanContext
from scanner.egress.errors import EgressError

_HSTS_MIN_SECONDS = 31536000


class HttpAdapter(BaseAdapter):
    name = "http"

    def run(self, context: ScanContext) -> dict[str, Any]:
        context.require_authorized()
        host = context.target.value

        https_response: dict[str, Any] | None = None
        plain_response: dict[str, Any] | None = None
        https_error: EgressError | None = None
        https_skipped: str | None = None

        try:
            candidate = context.client.fetch(host, path="/", scheme="https")
            if candidate.get("skipped"):
                https_skipped = str(candidate.get("reason", "HTTPS fetch unavailable"))
            else:
                https_response = candidate
        except EgressError as exc:
            https_error = exc

        # An asset may legitimately serve only plain HTTP. Still probe both
        # schemes through the same egress proxy so the report can distinguish
        # "no TLS" from a transport failure without losing the HTTP findings.
        try:
            candidate = context.client.fetch(host, path="/", scheme="http")
            if not candidate.get("skipped"):
                plain_response = candidate
        except EgressError:
            pass

        response = https_response or plain_response
        if response is None:
            if https_error is not None:
                return self._error(https_error.safe_message(), https_error.code)
            return self._skipped(https_skipped or "HTTP fetch unavailable")
        secure = https_response is not None

        context.cache["http_root_https"] = https_response
        context.cache["http_root"] = response
        headers = {str(key).lower(): str(value) for key, value in response.get("headers", {}).items()}
        findings: list[dict[str, Any]] = []
        if not secure:
            findings.append(
                self.find(
                    "HTTP_HTTPS_UNAVAILABLE",
                    "HTTPS is not available",
                    "The authorized target did not return a valid HTTPS response; checks use plain HTTP.",
                    "MEDIUM",
                    "potential",
                    {
                        "error": https_error.code if https_error is not None else None,
                        "reason": https_skipped,
                    },
                    "Enable TLS with a valid certificate and redirect plain HTTP to HTTPS.",
                )
            )

        def missing(rule_id: str, title: str, header: str, severity: str, recommendation: str) -> None:
            if header not in headers:
                findings.append(
                    self.find(
                        rule_id,
                        title,
                        f"The response did not include the {header} header.",
                        severity,
                        "potential",
                        {"header": header, "status": response.get("status")},
                        recommendation,
                    )
                )

        missing(
            "HTTP_MISSING_HSTS",
            "HTTP Strict Transport Security missing",
            "strict-transport-security",
            "MEDIUM",
            "Send Strict-Transport-Security with a long max-age and includeSubDomains.",
        )
        hsts = headers.get("strict-transport-security", "")
        match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
        if match and int(match.group(1)) < _HSTS_MIN_SECONDS:
            findings.append(
                self.find(
                    "HTTP_WEAK_HSTS",
                    "HSTS max-age is short",
                    "The advertised HSTS max-age is below one year.",
                    "LOW",
                    "potential",
                    {"strict_transport_security": hsts[:200]},
                    "Use a max-age of at least 31536000 seconds.",
                )
            )
        missing(
            "HTTP_MISSING_CSP",
            "Content Security Policy missing",
            "content-security-policy",
            "MEDIUM",
            "Define a restrictive Content-Security-Policy and monitor violations.",
        )
        missing(
            "HTTP_MISSING_CONTENT_TYPE_OPTIONS",
            "X-Content-Type-Options missing",
            "x-content-type-options",
            "LOW",
            "Send X-Content-Type-Options: nosniff.",
        )
        missing(
            "HTTP_MISSING_REFERRER_POLICY",
            "Referrer-Policy missing",
            "referrer-policy",
            "LOW",
            "Send a restrictive Referrer-Policy such as strict-origin-when-cross-origin.",
        )
        missing(
            "HTTP_MISSING_PERMISSIONS_POLICY",
            "Permissions-Policy missing",
            "permissions-policy",
            "LOW",
            "Send a Permissions-Policy restricting powerful browser features.",
        )

        for cookie in response.get("cookie_flags", []):
            if not isinstance(cookie, dict):
                continue
            absent = [
                name
                for name, present in (
                    ("Secure", cookie.get("secure")),
                    ("HttpOnly", cookie.get("httponly")),
                    ("SameSite", str(cookie.get("samesite", "None")).lower() != "none"),
                )
                if not present
            ]
            if absent:
                findings.append(
                    self.find(
                        "HTTP_COOKIE_ATTRS_MISSING",
                        "Cookie hardening attributes missing",
                        "An observed cookie is missing one or more hardening attributes.",
                        "MEDIUM",
                        "potential",
                        {"cookie_name": str(cookie.get("name", ""))[:100], "missing": absent},
                        "Set Secure, HttpOnly, and an explicit SameSite value on all cookies.",
                    )
                )

        exposed = [name for name in ("server", "x-powered-by") if name in headers]
        if exposed:
            findings.append(
                self.find(
                    "HTTP_SERVER_EXPOSURE",
                    "Server technology disclosed in headers",
                    "Response headers disclose server or framework information.",
                    "INFORMATIONAL",
                    "confirmed",
                    {"headers": exposed},
                    "Remove or genericize version-bearing Server and X-Powered-By headers.",
                )
            )

        enforcement = "not_checked"
        if plain_response is not None:
            location = str(plain_response.get("headers", {}).get("location", ""))
            if plain_response.get("status", 0) in (301, 302, 303, 307, 308) and location.startswith("https://"):
                enforcement = "redirect_to_https"
            elif 200 <= plain_response.get("status", 0) < 300:
                enforcement = "http_available"
                findings.append(
                    self.find(
                        "HTTP_HTTPS_NOT_ENFORCED",
                        "HTTPS not enforced",
                        "Plain HTTP served a successful response without redirecting to HTTPS.",
                        "MEDIUM",
                        "potential",
                        {"status": plain_response.get("status"), "scheme": "http"},
                        "Redirect all plain HTTP requests to HTTPS and enable HSTS.",
                    )
                )

        data = {
            "target": host,
            "status": response.get("status"),
            "scheme": "https" if secure else "http",
            "https_available": secure,
            "headers": headers,
            "cookie_flags": response.get("cookie_flags", []),
            "https_enforcement": enforcement,
            "bytes": response.get("bytes", 0),
            "final_url": response.get("final_url"),
        }
        return self._result("ok", data, findings)
