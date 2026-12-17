"""Single verification path used by both the worker and the egress proxy."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from scanner import config
from scanner.authorization.gate import GateClient, check_gate_authorization
from scanner.authorization.scope import (
    NormalizedTarget,
    is_uuid,
    normalize_scope,
    normalize_target,
)
from scanner.authorization.tokens import TokenClaims, verify_token
from scanner.egress.dns_guard import is_denied_hostname, is_denied_ip
from scanner.errors import AuthorizationError, ScopeError
from scanner.policies import Policy, normalize_policy


@dataclass
class AuthorizationContext:
    job_id: str
    scan_id: str | None
    organization_id: str
    asset_id: str
    grant_id: str | None
    target: NormalizedTarget
    scope: tuple[str, ...]
    token: str
    claims: TokenClaims
    policy: Policy
    deadline: datetime
    authorized: bool = True
    cache: dict[str, Any] = field(default_factory=dict)
    metrics: dict[str, int] = field(default_factory=lambda: {"requests": 0, "bytes": 0})

    def check_deadline(self, *, now: datetime | None = None) -> None:
        current = now or datetime.now(UTC)
        if current >= self.deadline:
            raise AuthorizationError("Scan deadline exceeded")


def _parse_iso(value: object, label: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise AuthorizationError(f"Missing {label}")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise AuthorizationError(f"Malformed {label}") from exc
    if parsed.tzinfo is None:
        raise AuthorizationError(f"{label} must be UTC-aware")
    return parsed.astimezone(UTC)


def _reject_denied_target(target: NormalizedTarget) -> None:
    if target.type == "ip" and is_denied_ip(target.value):
        raise AuthorizationError("Target address is in a denied range")
    if target.type == "domain" and is_denied_hostname(target.value):
        raise AuthorizationError("Target hostname is in a denied range")


def _require_policy_fields(policy: Mapping[str, Any], *, token: bool = False) -> None:
    missing = [name for name in config.REQUIRED_POLICY_FIELDS if name not in policy]
    if missing:
        label = "authorization token policy" if token else "job policy"
        raise AuthorizationError(f"Incomplete {label}: missing required fields")


def _compare_token_policy(job_policy: Policy, token_policy: Mapping[str, Any] | None) -> None:
    """A token may only narrow, never widen, a job's requested policy."""
    if token_policy is None:
        return
    _require_policy_fields(token_policy, token=True)
    allowed = normalize_policy(dict(token_policy))
    if not set(job_policy.modules).issubset(set(allowed.modules)):
        raise AuthorizationError("Authorization token does not permit a requested module")
    for field_name in (
        "max_duration_seconds",
        "http_rate_limit_per_second",
        "max_concurrency",
        "max_redirects",
        "max_response_bytes",
        "max_discovered_assets",
    ):
        token_value = getattr(allowed, field_name)
        job_value = getattr(job_policy, field_name)
        if token_value > job_value:
            raise AuthorizationError("Authorization token permits wider limits than the job")
    if not set(job_policy.ports).issubset(set(allowed.ports)):
        raise AuthorizationError("Authorization token does not permit a requested port")
    if job_policy.zap_enabled and not allowed.zap_enabled:
        raise AuthorizationError("Authorization token does not permit ZAP")


def _job_fields(job: Any) -> dict[str, Any]:
    if not isinstance(job, Mapping):
        raise AuthorizationError("Job payload must be a JSON object")
    for key in ("job_id", "scan_id", "organization_id", "asset_id", "target", "authorization", "policy"):
        if key not in job:
            raise AuthorizationError(f"Job payload is missing {key}")
    job_id, scan_id = job["job_id"], job["scan_id"]
    org_id, asset_id = job["organization_id"], job["asset_id"]
    if not all(is_uuid(value) for value in (job_id, scan_id, org_id, asset_id)):
        raise AuthorizationError("Job identifiers must be UUIDs")

    target_raw = job["target"]
    if not isinstance(target_raw, Mapping):
        raise AuthorizationError("Malformed target")
    try:
        target = normalize_target(target_raw.get("type"), target_raw.get("value"))
        _reject_denied_target(target)
        scope = normalize_scope(target_raw.get("authorized_scope"), target)
        for entry in scope:
            _reject_denied_target(
                NormalizedTarget(type="ip" if _looks_like_ip(entry) else "domain", value=entry)
            )
    except ScopeError as exc:
        raise AuthorizationError("Invalid target or authorized scope") from exc

    auth = job["authorization"]
    if not isinstance(auth, Mapping):
        raise AuthorizationError("Missing authorization grant")
    grant_id = auth.get("grant_id")
    if not is_uuid(grant_id):
        raise AuthorizationError("Malformed authorization grant")
    token = auth.get("token")
    if not isinstance(token, str) or not token:
        raise AuthorizationError("Missing authorization token")
    expires_at = _parse_iso(auth.get("expires_at"), "authorization expiry")

    policy_raw = job["policy"]
    if not isinstance(policy_raw, Mapping):
        raise AuthorizationError("Malformed policy")
    _require_policy_fields(policy_raw)

    deadline = None
    if job.get("deadline") is not None:
        deadline = _parse_iso(job["deadline"], "scan deadline")

    return {
        "job_id": str(job_id),
        "scan_id": str(scan_id),
        "organization_id": str(org_id),
        "asset_id": str(asset_id),
        "target": target,
        "scope": scope,
        "grant_id": str(grant_id),
        "token": token,
        "auth_expires_at": expires_at,
        "policy_raw": policy_raw,
        "deadline": deadline,
    }


def _build_context(
    *,
    claims: TokenClaims,
    token: str,
    target: NormalizedTarget,
    scope: tuple[str, ...],
    policy: Policy,
    now: datetime,
    auth_expires_at: datetime | None = None,
    job_deadline: datetime | None = None,
    scan_id: str | None = None,
) -> AuthorizationContext:
    # A token may outlive the scan; execution always stops at the earliest of
    # grant expiry, policy duration, and the caller's deadline.
    bounds = [now + timedelta(seconds=policy.max_duration_seconds), claims.expires_at]
    if auth_expires_at is not None:
        bounds.append(auth_expires_at)
    if job_deadline is not None:
        bounds.append(job_deadline)
    return AuthorizationContext(
        job_id=claims.job_id,
        scan_id=scan_id if scan_id is not None else claims.scan_id,
        organization_id=claims.organization_id,
        asset_id=claims.asset_id,
        grant_id=claims.grant_id,
        target=target,
        scope=scope,
        token=token,
        claims=claims,
        policy=policy,
        deadline=min(bounds),
    )


def verify_authorization(
    job: dict,
    *,
    gate_client: GateClient | None = None,
    now: datetime | None = None,
) -> AuthorizationContext:
    """Verify a whole job, including the gate's revocation state, before running."""
    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        raise AuthorizationError("Internal clock error")
    fields = _job_fields(job)
    claims = verify_token(fields["token"], now=current)

    if claims.job_id != fields["job_id"]:
        raise AuthorizationError("Token job_id mismatch")
    if claims.scan_id is not None and claims.scan_id != fields["scan_id"]:
        raise AuthorizationError("Token scan_id mismatch")
    if claims.organization_id != fields["organization_id"]:
        raise AuthorizationError("Token organization mismatch")
    if claims.asset_id != fields["asset_id"]:
        raise AuthorizationError("Token asset mismatch")
    if claims.grant_id is not None and claims.grant_id != fields["grant_id"]:
        raise AuthorizationError("Token grant_id mismatch")
    if claims.target != fields["target"]:
        raise AuthorizationError("Token target mismatch")
    if set(claims.scope) != set(fields["scope"]):
        raise AuthorizationError("Token target scope mismatch")
    if claims.expires_at > fields["auth_expires_at"] + timedelta(seconds=1):
        raise AuthorizationError("Token outlives the authorization grant")

    policy = normalize_policy(fields["policy_raw"])
    _compare_token_policy(policy, claims.policy)

    decision = check_gate_authorization(
        fields["job_id"],
        fields["token"],
        organization_id=fields["organization_id"],
        asset_id=fields["asset_id"],
        target=fields["target"],
        scope=fields["scope"],
        modules=policy.modules,
        scan_id=fields["scan_id"],
        client=gate_client,
    )
    if decision.revoked or decision.expires_at and current > decision.expires_at:
        raise AuthorizationError("Authorization grant is inactive or revoked")

    return _build_context(
        claims=claims,
        token=fields["token"],
        target=fields["target"],
        scope=fields["scope"],
        policy=policy,
        now=current,
        auth_expires_at=fields["auth_expires_at"],
        job_deadline=fields["deadline"],
        scan_id=fields["scan_id"],
    )


def verify_proxy_request(
    target_value: object,
    token: object,
    policy_payload: Any,
    *,
    gate_client: GateClient | None = None,
    now: datetime | None = None,
    require_exact_target: bool = True,
) -> AuthorizationContext:
    """Independently verify an adapter/proxy request before any dial."""
    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        raise AuthorizationError("Internal clock error")
    claims = verify_token(token, now=current)
    if not isinstance(target_value, str):
        raise ScopeError("Malformed target")
    try:
        candidate = normalize_target("ip" if _looks_like_ip(target_value) else "domain", target_value)
        _reject_denied_target(candidate)
    except ScopeError as exc:
        raise AuthorizationError("Invalid proxy target") from exc
    if candidate.value not in claims.scope:
        raise AuthorizationError("Target is outside the authorized scope")
    if require_exact_target and candidate != claims.target:
        raise AuthorizationError("Target differs from the authorized target")

    if not isinstance(policy_payload, Mapping):
        raise AuthorizationError("Malformed proxy policy")
    _require_policy_fields(policy_payload)
    policy = normalize_policy(dict(policy_payload))
    _compare_token_policy(policy, claims.policy)

    decision = check_gate_authorization(
        claims.job_id,
        str(token),
        organization_id=claims.organization_id,
        asset_id=claims.asset_id,
        target=candidate if require_exact_target else None,
        scope=claims.scope,
        modules=policy.modules,
        scan_id=claims.scan_id,
        client=gate_client,
    )
    if decision.revoked:
        raise AuthorizationError("Authorization grant is inactive or revoked")

    return _build_context(
        claims=claims,
        token=str(token),
        target=candidate,
        scope=claims.scope,
        policy=policy,
        now=current,
    )


def _looks_like_ip(value: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
