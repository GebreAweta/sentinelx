"""The only module that opens sockets to scan targets.

Every function receives an already-pinned IP address.  The authorized hostname
is used exclusively for the Host header and TLS SNI/verification.
"""

from __future__ import annotations

import http.client
import socket
import ssl
from dataclasses import dataclass
from typing import Any

from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

from scanner.egress import dns_guard
from scanner.egress.errors import EgressError

ALLOWED_DNS_TYPES = frozenset(
    {"A", "AAAA", "MX", "NS", "TXT", "CAA", "DNSKEY", "DS", "RRSIG", "SOA"}
)
_USER_AGENT = "SentinelX-Safe-Scanner/1.0"


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes


def _assert_pinned(pinned_ip: str) -> None:
    if dns_guard.is_denied_ip(pinned_ip):
        raise EgressError("Refusing to dial a denied address", code="TARGET_DENIED")


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Dial a pinned IP while presenting the authorized name for TLS SNI.

    ``HTTPSConnection`` uses ``host`` for both the socket destination and SNI.
    That is unsafe when the destination is a DNS-pinned address: the socket must
    go to the pinned IP, but certificate verification must use the authorized
    hostname. Overriding ``connect`` keeps those two values separate without
    ever re-resolving the hostname.
    """

    def __init__(
        self,
        pinned_ip: str,
        *,
        server_hostname: str,
        port: int,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(pinned_ip, port, timeout=timeout, context=context)
        self._server_hostname = server_hostname

    def connect(self) -> None:
        # Bypass HTTPSConnection.connect (which would use the pinned IP as SNI)
        # and open the socket to the pinned address only.
        http.client.HTTPConnection.connect(self)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self._server_hostname)


def open_http(
    pinned_ip: str,
    hostname: str,
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | None,
    timeout: float,
    max_bytes: int,
    *,
    use_tls: bool,
) -> HttpResponse:
    """Dial ``pinned_ip`` only, with ``hostname`` used for Host header and SNI."""
    _assert_pinned(pinned_ip)
    if method not in {"GET", "HEAD"}:
        raise EgressError("Unsupported HTTP method", code="METHOD_NOT_ALLOWED", status=405)

    context = None
    connection: http.client.HTTPConnection
    try:
        if use_tls:
            context = ssl.create_default_context()
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            connection = _PinnedHTTPSConnection(
                pinned_ip,
                port=port,
                timeout=timeout,
                context=context,
                server_hostname=hostname,
            )
        else:
            connection = http.client.HTTPConnection(pinned_ip, port, timeout=timeout)

        host_header = hostname if port in (80, 443) else f"{hostname}:{port}"
        try:
            # skip_host=True prevents http.client from sending the pinned IP as Host.
            connection.putrequest(method, path, skip_host=True)
            connection.putheader("Host", host_header)
            connection.putheader("User-Agent", _USER_AGENT)
            connection.putheader("Accept", "*/*")
            connection.putheader("Connection", "close")
            for name, value in (headers or {}).items():
                if name.lower() not in {"accept", "accept-language", "user-agent"}:
                    continue
                connection.putheader(name, value[:512])
            connection.endheaders()
            response = connection.getresponse()
            collected = bytearray()
            while True:
                chunk = response.read(min(65_536, max_bytes - len(collected) + 1))
                if not chunk:
                    break
                collected.extend(chunk)
                if len(collected) > max_bytes:
                    raise EgressError("Response exceeds maximum size", code="RESPONSE_TOO_LARGE", status=413)

            combined: dict[str, str] = {}
            for key, value in response.getheaders():
                lowered = key.lower()
                if lowered in combined:
                    combined[lowered] += "\n" + value
                else:
                    combined[lowered] = value
            return HttpResponse(status=int(response.status), headers=combined, body=bytes(collected))
        finally:
            # Python 3.14 removed HTTPConnection's context-manager protocol.
            connection.close()
    except EgressError:
        raise
    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as exc:
        raise EgressError("Target connection failed", code="UPSTREAM_ERROR", status=502) from exc


def _hostname_matches(hostname: str, cert: x509.Certificate) -> bool:
    candidate = hostname.lower().rstrip(".")
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        dns_names = [name.lower() for name in san.get_values_for_type(x509.DNSName)]
        ip_names = [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        dns_names = []
        ip_names = []
        attributes = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        dns_names = [attr.value.lower() for attr in attributes if isinstance(attr.value, str)]
    if dns_guard.is_denied_ip(candidate):
        ip_names = []
    if candidate in dns_names:
        return True
    for pattern in dns_names:
        if not pattern.startswith("*."):
            continue
        base = pattern[2:]
        if candidate.endswith("." + base) and len(candidate.split(".")) == len(base.split(".")) + 1:
            return True
    return candidate in ip_names


def probe_tls(
    pinned_ip: str,
    hostname: str,
    port: int,
    timeout: float,
) -> dict[str, Any]:
    """Inspect the certificate and protocol of a pinned TLS endpoint."""
    _assert_pinned(pinned_ip)
    port = int(port)
    if port not in (443, 8443):
        raise EgressError("Unsupported TLS port", code="TARGET_DENIED")

    def handshake(verify: bool) -> tuple[bytes | None, str | None, tuple[Any, ...] | None, int, str]:
        context = ssl.create_default_context() if verify else ssl._create_unverified_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = verify
        context.verify_mode = ssl.CERT_REQUIRED if verify else ssl.CERT_NONE
        with (
            socket.create_connection((pinned_ip, port), timeout=timeout) as raw,
            context.wrap_socket(raw, server_hostname=hostname) as tls_socket,
        ):
                der = tls_socket.getpeercert(binary_form=True)
                chain = []
                getter = getattr(tls_socket, "get_unverified_chain", None)
                if callable(getter):
                    chain = getter() or []
                error = ""
                return (
                    der,
                    tls_socket.version(),
                    tls_socket.cipher(),
                    len(chain) or 1,
                    error,
                )

    try:
        der, version, cipher, chain_length, detail = handshake(verify=True)
        chain_verified = True
    except ssl.SSLCertVerificationError as exc:
        der, version, cipher, chain_length, _ = handshake(verify=False)
        chain_verified = False
        detail = "certificate verification failed"
        del exc
    except (OSError, ssl.SSLError, ValueError) as exc:
        raise EgressError("TLS handshake failed", code="TLS_HANDSHAKE_FAILED", status=502) from exc

    result: dict[str, Any] = {
        "host": hostname,
        "port": port,
        "tls_version": version,
        "cipher": cipher[0] if cipher else None,
        "chain_verified": chain_verified,
        "chain_length": chain_length,
        "https_available": True,
        "hostname_verified": False,
        "certificate": None,
        "verification_error": detail[:200],
    }
    if not der:
        return result
    try:
        cert = x509.load_der_x509_certificate(der)
        issuer = cert.issuer.rfc4514_string()
        subject = cert.subject.rfc4514_string()
        result["certificate"] = {
            "issuer": issuer[:512],
            "subject": subject[:512],
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "serial_number": str(cert.serial_number)[:64],
        }
        result["hostname_verified"] = chain_verified and _hostname_matches(hostname, cert)
    except (ValueError, TypeError) as exc:
        raise EgressError("Certificate could not be parsed", code="TLS_PARSE_FAILED", status=502) from exc
    return result


def query_dns_records(name: str, record_type: str, timeout: float) -> dict[str, Any]:
    """Query one approved name/type with a fresh resolver, bounded output."""
    if record_type not in ALLOWED_DNS_TYPES:
        raise EgressError("Unsupported DNS record type", code="RECORD_TYPE_NOT_ALLOWED")
    try:
        import dns.resolver
    except ImportError as exc:
        raise EgressError("DNS resolver unavailable", code="DNS_UNAVAILABLE", status=503) from exc

    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = timeout
    resolver.lifetime = timeout
    try:
        answer = resolver.resolve(name, record_type, raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN:
        return {"status": "NXDOMAIN", "answers": []}
    except dns.resolver.NoNameservers as exc:
        raise EgressError("Authoritative DNS unavailable", code="DNS_UNAVAILABLE", status=503) from exc
    except (dns.resolver.NoAnswer, dns.resolver.LifetimeTimeout):
        return {"status": "NODATA", "answers": []}
    except Exception as exc:
        raise EgressError("DNS query failed", code="DNS_UNAVAILABLE", status=503) from exc

    answers = [str(item.to_text())[:512] for item in answer][:32]
    return {"status": "NOERROR" if answers else "NODATA", "answers": answers}


def zap_request(base_url: str, target: str, timeout: float, max_bytes: int) -> list[dict[str, Any]]:
    """Read passive alerts from an already configured ZAP instance (no spidering)."""
    import httpx

    url = f"{base_url.rstrip('/')}/JSON/core/view/alerts"
    params = {"baseurl": f"https://{target}"}
    budget = 0
    chunks: list[bytes] = []
    try:
        with (
            httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client,
            client.stream("GET", url, params=params) as response,
        ):
                if response.status_code != 200:
                    raise EgressError("ZAP returned an error", code="ZAP_ERROR", status=502)
                for chunk in response.iter_bytes(chunk_size=65_536):
                    budget += len(chunk)
                    if budget > max_bytes:
                        raise EgressError("ZAP response exceeds maximum size", code="RESPONSE_TOO_LARGE", status=413)
                    chunks.append(chunk)
    except EgressError:
        raise
    except Exception as exc:
        raise EgressError("ZAP is unavailable", code="ZAP_ERROR", status=502) from exc

    import json

    try:
        payload = json.loads(b"".join(chunks).decode("utf-8"))
    except (ValueError, UnicodeError) as exc:
        raise EgressError("ZAP returned invalid JSON", code="ZAP_ERROR", status=502) from exc
    alerts = payload.get("alerts", []) if isinstance(payload, dict) else []
    if not isinstance(alerts, list):
        return []
    safe: list[dict[str, Any]] = []
    for alert in alerts[:50]:
        if not isinstance(alert, dict):
            continue
        safe.append(
            {
                "name": str(alert.get("name", "ZAP passive alert"))[:200],
                "risk": str(alert.get("risk", "Informational"))[:32],
                "confidence": str(alert.get("confidence", "Medium"))[:32],
                "description": str(alert.get("description", ""))[:2000],
                "url": str(alert.get("url", ""))[:512],
                "solution": str(alert.get("solution", ""))[:2000],
                "cweid": str(alert.get("cweid", ""))[:16],
            }
        )
    return safe
