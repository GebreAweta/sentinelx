"""Opaque refresh token generation and hashing helpers."""

from __future__ import annotations

import hashlib
import hmac
import secrets


def generate_refresh_token() -> str:
    """256 bits of entropy, URL-safe, never stored in plaintext."""
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def tokens_equal(left: str, right: str) -> bool:
    return hmac.compare_digest(left, right)
