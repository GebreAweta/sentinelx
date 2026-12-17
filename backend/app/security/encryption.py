"""Fernet encryption for MFA secrets and other small sensitive values."""

from __future__ import annotations

from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken

from app.config import settings
from app.errors import AppError


@lru_cache(maxsize=1)
def _fernet() -> Fernet:
    try:
        return Fernet(settings.encryption_key.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise AppError("Encryption key is invalid", code="ENCRYPTION_MISCONFIGURED", status_code=500) from exc


def encrypt_secret(value: str) -> str:
    return _fernet().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_secret(value: str) -> str:
    try:
        return _fernet().decrypt(value.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, UnicodeDecodeError) as exc:
        raise AppError("Encrypted value could not be decoded", code="DECRYPTION_FAILED", status_code=500) from exc
