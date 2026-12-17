"""Authorization gate, signed grants, and exact target scope verification."""

from scanner.authorization.gate import GateClient, GateDecision, check_gate_authorization
from scanner.authorization.tokens import TokenClaims, build_token, verify_token
from scanner.authorization.verifier import (
    AuthorizationContext,
    verify_authorization,
    verify_proxy_request,
)

__all__ = [
    "AuthorizationContext",
    "GateClient",
    "GateDecision",
    "TokenClaims",
    "build_token",
    "check_gate_authorization",
    "verify_authorization",
    "verify_proxy_request",
    "verify_token",
]
