from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

from ishastra.core import store


class RLSTenantMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):

        tenant_id = getattr(request.state, "tenant_id", None)

        if tenant_id and tenant_id != "anonymous":
            db = await store.get_database()
            if db.is_postgresql():
                db.set_tenant_context(tenant_id)

        try:
            response = await call_next(request)
        finally:
            db = await store.get_database()
            if db.is_postgresql():
                db.set_tenant_context(None)

        return response


async def get_db_with_tenant(tenant_id: str | None = None):
    db = await store.get_database()
    return db.transaction_with_tenant(tenant_id)


async def get_tenant_db(
    request: Request,
    tenant_id: str | None = None,
):
    if tenant_id is None:
        tenant_id = getattr(request.state, "tenant_id", None)
        if tenant_id == "anonymous":
            tenant_id = None

    db = await store.get_database()
    async with db.transaction_with_tenant(tenant_id) as conn:
        yield conn
