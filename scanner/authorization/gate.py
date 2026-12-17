"""Client for the authoritative authorization gate (GET /internal/authorize).

The gate is the only place that can tell us whether a grant was revoked. Any
gate failure, missing field, or mismatch fails closed: no scan is started.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx

from scanner import config
from scanner.authorization.scope import (
    NormalizedTarget,
    _is_ip_literal,
    normalize_scope,
    normalize_target,
)
from scanner.errors import AuthorizationError, ScopeError


@dataclass(frozen=True)
class GateDecision:
    authorized: bool
    job_id: str
    organization_id: str
    asset_id: str
    target: NormalizedTarget | None = None
    scope: tuple[str, ...] = ()
    grant_id: str | None = None
    revoked: bool = False
    expires_at: datetime | None = None


class GateClient:
    """Credentialed gate client with no positive cache (revocation is immediate)."""

    def __init__(
        self,
        base_url: str | None = None,
        service_token: str | None = None,
        client: Any | None = None,
        timeout: float = 5.0,
    ) -> None:
        self.base_url = (base_url if base_url is not None else config.gate_url()).rstrip("/")
        self.service_token = service_token if service_token is not None else config.service_token()
        self.timeout = timeout
        self._client = client

    def _http(self) -> Any:
        if self._client is not None:
            return self._client
        return httpx.Client(timeout=self.timeout, trust_env=False)

    @staticmethod
    def _parse_expiry(value: Any) -> datetime | None:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return datetime.fromtimestamp(float(value), tz=UTC)
        if not isinstance(value, str):
            return None
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return None
        return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)

    def authorize(
        self,
        job_id: str,
        *,
        organization_id: str | None = None,
        asset_id: str | None = None,
        token: str = "",
        scan_id: str | None = None,
        target: NormalizedTarget | None = None,
        scope: tuple[str, ...] = (),
        modules: tuple[str, ...] = (),
    ) -> GateDecision:
        del token  # kept for call symmetry; never logged or serialized
        if not self.base_url:
            raise AuthorizationError("Authorization gate is not configured")
        if not self.service_token or config.is_placeholder(self.service_token):
            raise AuthorizationError("Scanner service credential is not configured")

        params: dict[str, str] = {"job_id": job_id}
        if scan_id:
            params["scan_id"] = scan_id
        if organization_id:
            params["organization_id"] = organization_id
        if asset_id:
            params["asset_id"] = asset_id
        if target is not None:
            params["target_type"] = target.type
            params["target_value"] = target.value
            params["authorized_scope"] = json.dumps(list(scope or (target.value,)))
        if modules:
            params["modules"] = ",".join(modules)

        headers = {
            "X-Scanner-Service-Token": self.service_token,
            "Authorization": f"Bearer {self.service_token}",
            "Accept": "application/json",
        }
        client = self._http()
        url = f"{self.base_url}/internal/authorize"
        try:
            response = client.get(url, params=params, headers=headers, timeout=self.timeout)
            status = int(getattr(response, "status_code", 0))
            if status in (404, 405):
                # Older gate deployments only expose POST /internal/authorize.
                body = dict(params)
                if modules:
                    # The POST contract expects a list; the GET form encodes the
                    # same modules as a comma-separated query parameter.
                    body["modules"] = list(modules)
                if target is not None:
                    body["target"] = {
                        "type": target.type,
                        "value": target.value,
                        "authorized_scope": list(scope or (target.value,)),
                    }
                    body.pop("target_type", None)
                    body.pop("target_value", None)
                    body.pop("authorized_scope", None)
                response = client.post(url, json=body, headers=headers, timeout=self.timeout)
                status = int(getattr(response, "status_code", 0))
            if status != 200:
                raise AuthorizationError("Authorization gate refused the job")
            payload = response.json()
        except AuthorizationError:
            raise
        except Exception as exc:  # network/JSON errors are deliberately opaque
            raise AuthorizationError("Authorization gate is unavailable") from exc
        finally:
            close = getattr(client, "close", None)
            if close is not None and self._client is None:
                # Best-effort cleanup; a failed close must not mask the gate decision.
                with suppress(Exception):
                    close()

        if not isinstance(payload, Mapping):
            raise AuthorizationError("Invalid authorization gate response")
        if payload.get("authorized") is False or payload.get("revoked") is True:
            raise AuthorizationError("Authorization grant is inactive or revoked")
        if not payload.get("token") and not payload.get("authorized"):
            raise AuthorizationError("Incomplete authorization gate response")

        gate_job = payload.get("job_id")
        if gate_job is None or str(gate_job) != job_id:
            raise AuthorizationError("Authorization gate job mismatch")
        gate_org = payload.get("organization_id", payload.get("org"))
        gate_asset = payload.get("asset_id", payload.get("asset"))
        if organization_id is not None and str(gate_org) != organization_id:
            raise AuthorizationError("Authorization gate organization mismatch")
        if asset_id is not None and str(gate_asset) != asset_id:
            raise AuthorizationError("Authorization gate asset mismatch")
        if not isinstance(gate_org, str) or not isinstance(gate_asset, str):
            raise AuthorizationError("Invalid authorization gate response")

        expires_at = self._parse_expiry(payload.get("expires_at"))
        if expires_at is not None and datetime.now(UTC) > expires_at:
            raise AuthorizationError("Authorization grant has expired")

        parsed_target: NormalizedTarget | None = None
        parsed_scope: tuple[str, ...] = ()
        gate_target = payload.get("target")
        if isinstance(gate_target, Mapping):
            try:
                parsed_target = normalize_target(gate_target.get("type"), gate_target.get("value"))
                parsed_scope = normalize_scope(gate_target.get("authorized_scope"), parsed_target)
            except ScopeError as exc:
                raise AuthorizationError("Invalid authorization gate target") from exc
        elif isinstance(gate_target, str):
            target_type = target.type if target is not None else ("ip" if _is_ip_literal(gate_target) else "domain")
            try:
                parsed_target = normalize_target(target_type, gate_target)
                raw_scope = payload.get("authorized_scope", scope or (gate_target,))
                parsed_scope = normalize_scope(raw_scope, parsed_target)
            except ScopeError as exc:
                raise AuthorizationError("Invalid authorization gate target") from exc

        return GateDecision(
            authorized=True,
            job_id=str(gate_job),
            organization_id=gate_org,
            asset_id=gate_asset,
            target=parsed_target,
            scope=parsed_scope,
            grant_id=str(value) if (value := payload.get("grant_id")) else None,
            revoked=payload.get("revoked") is True,
            expires_at=expires_at,
        )


def check_gate_authorization(
    job_id: str,
    token: str,
    *,
    organization_id: str | None = None,
    asset_id: str | None = None,
    target: NormalizedTarget | None = None,
    scope: tuple[str, ...] = (),
    modules: tuple[str, ...] = (),
    scan_id: str | None = None,
    client: GateClient | None = None,
) -> GateDecision:
    gate = client or GateClient()
    decision = gate.authorize(
        job_id,
        organization_id=organization_id,
        asset_id=asset_id,
        token=token,
        scan_id=scan_id,
        target=target,
        scope=scope,
        modules=modules,
    )
    if target is not None and decision.target is not None and decision.target.value != target.value:
        raise AuthorizationError("Authorization gate target mismatch")
    if scope and decision.scope and set(decision.scope) != set(scope):
        raise AuthorizationError("Authorization gate scope mismatch")
    return decision
