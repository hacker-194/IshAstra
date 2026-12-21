from __future__ import annotations

import secrets

from fastapi import Depends, Header, HTTPException, Request, status

CSRF_COOKIE_NAME = "ishastra_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"
CSRF_FORM_FIELD = "csrf_token"


async def get_csrf_token_from_cookie(request: Request) -> str | None:
    return request.cookies.get(CSRF_COOKIE_NAME)


async def get_csrf_token_from_header(
    x_csrf_token: str | None = Header(default=None, alias=CSRF_HEADER_NAME),
) -> str | None:
    return x_csrf_token


async def get_csrf_token_from_form(request: Request) -> str | None:
    form = await request.form()
    value = form.get(CSRF_FORM_FIELD)
    if isinstance(value, str):
        return value
    return None


async def validate_csrf_token(
    request: Request,
    cookie_token: str | None = Depends(get_csrf_token_from_cookie),
    header_token: str | None = Depends(get_csrf_token_from_header),
    form_token: str | None = Depends(get_csrf_token_from_form),
) -> bool:

    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return True

    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        return True

    if not cookie_token:
        return True

    submitted_token = header_token or form_token
    if not submitted_token:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token missing. Include X-CSRF-Token header or csrf_token form field.",
        )

    if not secrets.compare_digest(cookie_token, submitted_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid CSRF token",
        )

    return True


class CSRFMiddleware:
    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        await self.app(scope, receive, send)
