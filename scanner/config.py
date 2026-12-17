"""Environment configuration and immutable safety ceilings.

Environment variables may only *lower* the hard ceilings defined here.  Client
supplied job policy values are never able to raise them.
"""

from __future__ import annotations

import hashlib
import os

ALLOWED_MODULES: tuple[str, ...] = (
    "dns",
    "tls",
    "http",
    "network",
    "web",
    "tech",
    "posture",
)

# Only these ports may ever be reported or passed to the Nmap runner.  They are
# the standard "top ports" style set; no user-defined port ranges are accepted.
SAFE_PORTS: frozenset[int] = frozenset(
    {
        20,
        21,
        22,
        25,
        53,
        80,
        110,
        123,
        143,
        443,
        465,
        587,
        993,
        995,
        3306,
        3389,
        5432,
        8080,
        8443,
    }
)

# Hard ceilings: independent of any job payload and of any client configuration.
HARD_DURATION_SECONDS = 900
HARD_RATE_PER_SECOND = 10
HARD_CONCURRENCY = 8
HARD_REDIRECTS = 2
HARD_RESPONSE_BYTES = 2 * 1024 * 1024
HARD_DISCOVERED_ASSETS = 25
HARD_PORTS = 20
HARD_REQUEST_TIMEOUT_SECONDS = 10
HARD_TLS_TIMEOUT_SECONDS = 10
HARD_NMAP_TIMEOUT_SECONDS = 60
HARD_ZAP_TIMEOUT_SECONDS = 10
HARD_DNS_TIMEOUT_SECONDS = 5
HARD_DNS_NAMES = 4
HARD_DNS_TYPES = 8
HARD_BODY_CHARS = 65_536
HARD_TOKEN_CHARS = 8_192

# Required policy fields in a job/token.  Missing values fall back to safe
# defaults only where the contract explicitly marks them optional.
REQUIRED_POLICY_FIELDS: tuple[str, ...] = (
    "modules",
    "max_duration_seconds",
    "http_rate_limit_per_second",
    "max_concurrency",
    "max_redirects",
    "max_response_bytes",
)

# The scanner is deliberately given no database or general Redis credentials.
# These names are only used to build the restricted broker/backend clients.
BROKER_ENV = "SCANNER_REDIS_URL"
RESULT_BACKEND_ENV = "SCANNER_RESULT_BACKEND"
GATE_URL_ENV = "SCANNER_GATE_URL"
PROXY_URL_ENV = "EGRESS_PROXY_URL"
SERVICE_TOKEN_ENV = "SCANNER_SERVICE_TOKEN"
ZAP_URL_ENV = "SCANNER_ZAP_URL"

# Shared HMAC secret names, in priority order.  The gate and the scanner must be
# configured with the same value; no secret is baked into an image or source.
AUTH_SECRET_ENV_NAMES: tuple[str, ...] = (
    "SCANNER_AUTHORIZATION_SECRET",
    "SCANNER_HMAC_SECRET",
    "SCANNER_TOKEN_SECRET",
    "SCANNER_SERVICE_TOKEN",
    "SECRET_KEY",
)

_PLACEHOLDER_PREFIXES = ("CHANGE_ME", "changeme", "REPLACE_ME")


def env(name: str, default: str = "") -> str:
    value = os.environ.get(name, default)
    return value if isinstance(value, str) else default


def is_placeholder(value: str) -> bool:
    return not value or any(value.upper().startswith(p.upper()) for p in _PLACEHOLDER_PREFIXES)


def auth_secrets() -> tuple[str, ...]:
    """All accepted HMAC keys (never logged).

    The gate derives its signing key as SHA-256(scanner service token); direct
    shared-secret env vars are also supported for independent deployments.
    """
    candidates: list[str] = []
    for name in AUTH_SECRET_ENV_NAMES:
        value = env(name).strip()
        if value and not is_placeholder(value) and value not in candidates:
            candidates.append(value)
    credential = service_token()
    if credential and not is_placeholder(credential):
        derived = hashlib.sha256(credential.encode("utf-8")).hexdigest()
        if derived not in candidates:
            candidates.append(derived)
    return tuple(candidates)


def auth_secret() -> str:
    """Return the primary HMAC shared secret (never logged or returned)."""
    secrets = auth_secrets()
    return secrets[0] if secrets else ""


def service_token() -> str:
    return env(SERVICE_TOKEN_ENV).strip()


def gate_url() -> str:
    return env(GATE_URL_ENV, "http://authorization-gate:8001").strip().rstrip("/")


def proxy_url() -> str:
    return env(PROXY_URL_ENV, "http://egress-proxy:8002").strip().rstrip("/")


def zap_url() -> str:
    return env(ZAP_URL_ENV).strip().rstrip("/")


def zap_globally_enabled() -> bool:
    return env("ZAP_ENABLED", "false").strip().lower() in {"1", "true", "yes", "on"}


def env_ceiling(name: str, default: int, ceiling: int, minimum: int = 1) -> int:
    """Read an integer limit from env; values above ``ceiling`` are clamped down."""
    try:
        value = int(env(name, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(value, ceiling))
