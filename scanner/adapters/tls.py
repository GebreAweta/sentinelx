"""Certificate and transport observations from passive TLS handshakes."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from scanner.adapters.base import BaseAdapter, ScanContext
from scanner.egress.errors import EgressError

_WEAK_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


class TlsAdapter(BaseAdapter):
    name = "tls"

    def run(self, context: ScanContext) -> dict[str, Any]:
        context.require_authorized()
        try:
            probe = context.client.probe_tls(context.target.value, port=443)
        except EgressError as exc:
            if exc.code in {"TLS_HANDSHAKE_FAILED", "UPSTREAM_ERROR", "TARGET_DENIED"}:
                return self._result(
                    "ok",
                    {"target": context.target.value, "https_available": False, "error": {"code": exc.code}},
                    [
                        self.find(
                            "TLS_HTTPS_UNAVAILABLE",
                            "HTTPS handshake unavailable",
                            "A standard TLS handshake to the authorized host did not complete.",
                            "MEDIUM",
                            "confirmed",
                            {"host": context.target.value, "port": 443, "code": exc.code},
                            "Ensure HTTPS is available with a valid certificate on port 443.",
                        )
                    ],
                )
            return self._error(exc.safe_message(), exc.code)

        if probe.get("skipped"):
            return self._skipped(str(probe.get("reason", "TLS probe unavailable")))

        findings: list[dict[str, Any]] = []
        certificate = probe.get("certificate") if isinstance(probe.get("certificate"), dict) else None
        if probe.get("tls_version") in _WEAK_VERSIONS:
            findings.append(
                self.find(
                    "TLS_WEAK_PROTOCOL",
                    "Legacy TLS protocol negotiated",
                    "The endpoint negotiated a deprecated TLS/SSL protocol version.",
                    "HIGH",
                    "confirmed",
                    {"tls_version": probe.get("tls_version")},
                    "Disable SSLv3, TLS 1.0, and TLS 1.1; require TLS 1.2 or newer.",
                )
            )
        if probe.get("chain_verified") is False:
            findings.append(
                self.find(
                    "TLS_CHAIN_UNVERIFIED",
                    "Certificate chain could not be verified",
                    "The presented certificate chain failed standard trust verification.",
                    "MEDIUM",
                    "confirmed",
                    {"host": probe.get("host"), "error": probe.get("verification_error")},
                    "Install a complete, publicly trusted certificate chain.",
                )
            )
        if certificate is not None and probe.get("hostname_verified") is False:
            findings.append(
                self.find(
                    "TLS_HOSTNAME_MISMATCH",
                    "Certificate hostname mismatch",
                    "The certificate does not cover the authorized hostname.",
                    "HIGH",
                    "confirmed",
                    {"host": probe.get("host"), "subject": certificate.get("subject", "")},
                    "Issue a certificate that includes the authorized hostname.",
                )
            )
        if certificate is not None:
            not_after = str(certificate.get("not_after", ""))[:64]
            try:
                expiry = datetime.fromisoformat(not_after)
            except ValueError:
                expiry = None
            if expiry is not None:
                now = datetime.now(UTC)
                days = (expiry - now).total_seconds() / 86400
                if days <= 0:
                    findings.append(
                        self.find(
                            "TLS_CERT_EXPIRED",
                            "TLS certificate expired",
                            "The presented certificate is no longer valid.",
                            "HIGH",
                            "confirmed",
                            {"not_after": not_after, "issuer": certificate.get("issuer", "")},
                            "Renew the certificate and automate renewal.",
                        )
                    )
                elif days <= 30:
                    findings.append(
                        self.find(
                            "TLS_CERT_EXPIRING_SOON",
                            "TLS certificate expires soon",
                            "The presented certificate expires within 30 days.",
                            "MEDIUM",
                            "confirmed",
                            {"not_after": not_after, "days_remaining": round(days, 1)},
                            "Renew the certificate and automate renewal.",
                        )
                    )
        if isinstance(probe.get("chain_length"), int) and probe["chain_length"] < 2:
            findings.append(
                self.find(
                    "TLS_CHAIN_INCOMPLETE",
                    "Incomplete certificate chain",
                    "Only one certificate was presented during the TLS handshake.",
                    "LOW",
                    "potential",
                    {"chain_length": probe["chain_length"]},
                    "Include intermediate certificates in the served chain.",
                )
            )

        data = {
            "target": context.target.value,
            "https_available": bool(probe.get("https_available")),
            "tls_version": probe.get("tls_version"),
            "cipher": probe.get("cipher"),
            "issuer": certificate.get("issuer") if certificate else None,
            "subject": certificate.get("subject") if certificate else None,
            "not_before": certificate.get("not_before") if certificate else None,
            "not_after": certificate.get("not_after") if certificate else None,
            "chain_verified": probe.get("chain_verified"),
            "hostname_verified": probe.get("hostname_verified"),
            "chain_length": probe.get("chain_length"),
        }
        return self._result("ok", data, findings)
