"""Strict normalization of org scan policy with hard, client-independent caps."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from scanner import config
from scanner.errors import PolicyError


@dataclass(frozen=True)
class Policy:
    modules: tuple[str, ...]
    max_duration_seconds: int
    http_rate_limit_per_second: int
    max_concurrency: int
    max_redirects: int
    max_response_bytes: int
    max_discovered_assets: int
    ports: tuple[int, ...]
    nmap_profile: str
    zap_enabled: bool
    request_timeout_seconds: int

    def as_dict(self) -> dict[str, Any]:
        return policy_to_dict(self)


def _integer(
    raw: Mapping[str, Any],
    key: str,
    default: int,
    floor: int,
    ceiling: int,
) -> int:
    value = raw.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise PolicyError(f"Invalid policy field: {key}")
    if value < floor:
        raise PolicyError(f"Out-of-range policy field: {key}")
    return max(floor, min(value, ceiling))


def normalize_policy(raw: Any, *, env: Mapping[str, str] | None = None) -> Policy:
    """Validate and clamp a policy dict.

    Unknown keys are ignored. Malformed or out-of-range values are rejected
    rather than silently coerced. Values above a hard ceiling are clamped down;
    they can never raise a limit.
    """
    if not isinstance(raw, Mapping):
        raise PolicyError("Policy must be a JSON object")

    environ: Mapping[str, str] = env if env is not None else {}

    def env_int(name: str, default: int, ceiling: int) -> int:
        source = environ.get(name)
        if source is None:
            from os import environ as process_env

            source = process_env.get(name)
        try:
            parsed = int(source) if source is not None else default
        except (TypeError, ValueError):
            parsed = default
        return max(1, min(parsed, ceiling))

    modules_raw = raw.get("modules", ["dns", "tls", "http"])
    if not isinstance(modules_raw, (list, tuple)) or not modules_raw:
        raise PolicyError("Invalid policy field: modules")
    modules: list[str] = []
    for item in modules_raw:
        if not isinstance(item, str) or item not in config.ALLOWED_MODULES:
            raise PolicyError("Unsupported scan module requested")
        if item not in modules:
            modules.append(item)
    if len(modules) > len(config.ALLOWED_MODULES):
        raise PolicyError("Too many scan modules requested")

    ports_raw = raw.get("ports", [80, 443])
    if not isinstance(ports_raw, (list, tuple)) or len(ports_raw) > config.HARD_PORTS:
        raise PolicyError("Invalid policy field: ports")
    ports: list[int] = []
    for port in ports_raw:
        if isinstance(port, bool) or not isinstance(port, int) or port not in config.SAFE_PORTS:
            raise PolicyError("Unsupported port requested")
        if port not in ports:
            ports.append(port)
    if not ports:
        ports = [80, 443]

    profile = raw.get("nmap_profile", "safe")
    if profile != "safe":
        # Never accept "aggressive", "intense", "custom", etc.
        raise PolicyError("Only the safe Nmap profile is permitted")

    zap_raw = raw.get("zap_enabled", False)
    if not isinstance(zap_raw, bool):
        raise PolicyError("Invalid policy field: zap_enabled")
    zap_enabled_flag = environ.get("ZAP_ENABLED")
    if zap_enabled_flag is None:
        from os import environ as process_env

        zap_enabled_flag = process_env.get("ZAP_ENABLED", "false")
    zapped = str(zap_enabled_flag).strip().lower() in {"1", "true", "yes", "on"}
    zap_enabled = bool(zap_raw and zapped)

    duration = _integer(raw, "max_duration_seconds", 900, 1, config.HARD_DURATION_SECONDS)
    rate = _integer(
        raw,
        "http_rate_limit_per_second",
        5,
        1,
        config.HARD_RATE_PER_SECOND,
    )
    concurrency = _integer(raw, "max_concurrency", 4, 1, config.HARD_CONCURRENCY)
    redirects = _integer(raw, "max_redirects", 0, 0, config.HARD_REDIRECTS)
    max_bytes = _integer(raw, "max_response_bytes", 1024 * 1024, 1, config.HARD_RESPONSE_BYTES)
    max_assets = _integer(raw, "max_discovered_assets", 25, 1, config.HARD_DISCOVERED_ASSETS)

    # Environment ceilings can only tighten the per-request timeout.
    timeout_ceiling = env_int("SCAN_REQUEST_TIMEOUT_SECONDS", 10, config.HARD_REQUEST_TIMEOUT_SECONDS)

    return Policy(
        modules=tuple(modules),
        max_duration_seconds=min(
            duration,
            env_int("SCAN_MAX_DURATION_SECONDS", 900, config.HARD_DURATION_SECONDS),
        ),
        http_rate_limit_per_second=min(
            rate,
            env_int("SCAN_HTTP_RATE_LIMIT", 5, config.HARD_RATE_PER_SECOND),
        ),
        max_concurrency=min(
            concurrency,
            env_int("SCAN_MAX_CONCURRENCY", 4, config.HARD_CONCURRENCY),
        ),
        max_redirects=min(
            redirects,
            env_int("SCAN_MAX_REDIRECTS", 0, config.HARD_REDIRECTS),
        ),
        max_response_bytes=min(
            max_bytes,
            env_int("SCAN_MAX_RESPONSE_BYTES", 1024 * 1024, config.HARD_RESPONSE_BYTES),
        ),
        max_discovered_assets=min(
            max_assets,
            env_int("SCAN_MAX_DISCOVERED_ASSETS", 25, config.HARD_DISCOVERED_ASSETS),
        ),
        ports=tuple(ports),
        nmap_profile="safe",
        zap_enabled=zap_enabled,
        request_timeout_seconds=timeout_ceiling,
    )


def policy_to_dict(policy: Policy) -> dict[str, Any]:
    return {
        "modules": list(policy.modules),
        "max_duration_seconds": policy.max_duration_seconds,
        "http_rate_limit_per_second": policy.http_rate_limit_per_second,
        "max_concurrency": policy.max_concurrency,
        "max_redirects": policy.max_redirects,
        "max_response_bytes": policy.max_response_bytes,
        "max_discovered_assets": policy.max_discovered_assets,
        "ports": list(policy.ports),
        "nmap_profile": policy.nmap_profile,
        "zap_enabled": policy.zap_enabled,
    }
