"""Authentication cookie helpers."""

from __future__ import annotations

from typing import Any

from fastapi import Response

from app.config import settings
from app.security.csrf import CSRF_COOKIE

ACCESS_COOKIE = "sid"
REFRESH_COOKIE = "refresh"
COOKIE_PATH = "/"


def _base_cookie_kwargs(*, httponly: bool, max_age: int | None) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "httponly": httponly,
        "secure": settings.cookie_secure,
        "samesite": "Strict",
        "path": COOKIE_PATH,
    }
    if max_age is not None:
        kwargs["max_age"] = max_age
    return kwargs


def set_auth_cookies(response: Response, access_token: str, refresh_token: str) -> None:
    response.set_cookie(
        ACCESS_COOKIE,
        access_token,
        **_base_cookie_kwargs(httponly=True, max_age=settings.access_token_ttl_minutes * 60),
    )
    response.set_cookie(
        REFRESH_COOKIE,
        refresh_token,
        **_base_cookie_kwargs(httponly=True, max_age=settings.refresh_token_ttl_days * 86400),
    )


def clear_auth_cookies(response: Response) -> None:
    for name in (ACCESS_COOKIE, REFRESH_COOKIE):
        response.delete_cookie(
            name,
            path=COOKIE_PATH,
            secure=settings.cookie_secure,
            samesite="Strict",
        )
    response.delete_cookie(
        CSRF_COOKIE,
        path=COOKIE_PATH,
        secure=settings.cookie_secure,
        samesite="Strict",
    )
