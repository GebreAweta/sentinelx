"""Double-submit CSRF protection middleware and dependency."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Awaitable, Callable

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, Response

from app.config import settings
from app.errors import envelope

CSRF_COOKIE = "csrf"
CSRF_HEADER = "X-CSRF-Token"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})
_EXEMPT_PATHS = frozenset({"/health", "/ready", "/docs", "/openapi.json", "/redoc"})


def _sign(nonce: str) -> str:
    return hmac.new(settings.csrf_secret.encode(), nonce.encode(), hashlib.sha256).hexdigest()[:32]


def generate_csrf_token() -> str:
    nonce = secrets.token_urlsafe(24)
    return f"{nonce}.{_sign(nonce)}"


def verify_csrf_token(token: str | None) -> bool:
    if not token or "." not in token:
        return False
    nonce, signature = token.rsplit(".", 1)
    if not nonce or not signature:
        return False
    return hmac.compare_digest(signature, _sign(nonce))


def csrf_cookie_kwargs() -> dict[str, object]:
    return {
        "httponly": False,
        "secure": settings.cookie_secure,
        "samesite": "Strict",
        "path": "/",
        "max_age": 60 * 60 * 24 * 7,
    }


class CSRFMiddleware(BaseHTTPMiddleware):
    """Ensure every response exposes a CSRF cookie and mutations present it."""

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        cookie_token = request.cookies.get(CSRF_COOKIE)
        needs_cookie = cookie_token is None or not verify_csrf_token(cookie_token)
        if needs_cookie:
            cookie_token = generate_csrf_token()

        request.state.csrf_cookie_token = cookie_token
        if request.method not in SAFE_METHODS and request.url.path not in _EXEMPT_PATHS:
            header_token = request.headers.get(CSRF_HEADER)
            valid = bool(
                header_token
                and cookie_token
                and hmac.compare_digest(header_token, cookie_token)
                and verify_csrf_token(header_token)
            )
            request.state.csrf_valid = valid
            if not valid:
                response: Response = JSONResponse(
                    status_code=403,
                    content=envelope("CSRF_FAILED", "CSRF token missing or invalid"),
                )
                if needs_cookie:
                    response.set_cookie(CSRF_COOKIE, cookie_token, **csrf_cookie_kwargs())  # type: ignore[arg-type]
                return response
        else:
            request.state.csrf_valid = True

        response = await call_next(request)
        if needs_cookie:
            response.set_cookie(CSRF_COOKIE, cookie_token, **csrf_cookie_kwargs())  # type: ignore[arg-type]
        return response


def set_csrf_cookie(response: Response, token: str) -> None:
    response.set_cookie(CSRF_COOKIE, token, **csrf_cookie_kwargs())  # type: ignore[arg-type]


def require_csrf(request: Request) -> None:
    """Route-level dependency: revalidate the double-submit pair."""
    if request.method in SAFE_METHODS:
        return
    cookie_token = request.cookies.get(CSRF_COOKIE)
    header_token = request.headers.get(CSRF_HEADER)
    if not (
        header_token
        and cookie_token
        and hmac.compare_digest(header_token, cookie_token)
        and verify_csrf_token(header_token)
    ):
        from app.errors import AuthorizationError

        raise AuthorizationError("CSRF token missing or invalid", code="CSRF_FAILED")
