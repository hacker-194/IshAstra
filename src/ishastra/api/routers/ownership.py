from __future__ import annotations

import asyncio
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from ishastra.api.csrf import validate_csrf_token
from ishastra.api.deps import Tenant, audit_async, require_auth
from ishastra.api.schemas import OwnershipChallengeRequest, OwnershipVerifyRequest
from ishastra.core import store
from ishastra.core.ownership import (
    CHALLENGE_PREFIX,
    generate_challenge,
    is_local_host,
    normalize_host,
    verify_ownership,
)

router = APIRouter(prefix="/api/ownership")


def _challenge_body(host: str, token: str, method: str = "dns") -> dict[str, Any]:
    return {
        "host": host,
        "token": token,
        "record_name": f"_ishastra-challenge.{host}",
        "record_value": f"{CHALLENGE_PREFIX}{token}",
        "http_url": f"https://{host}/.well-known/ishastra-verification.txt",
        "http_value": token,
        "method": method,
    }


def _normalized_host(raw: str) -> str:
    try:
        host = normalize_host(raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    if is_local_host(host):
        raise HTTPException(status_code=400, detail="local targets need no ownership verification")
    return host


@router.post("/challenges")
async def create_ownership_challenge(
    req: OwnershipChallengeRequest,
    tenant: Tenant = Depends(require_auth),
    _csrf: bool = Depends(validate_csrf_token),
) -> dict[str, Any]:
    host = _normalized_host(req.host)
    token = generate_challenge()
    await store.save_ownership_challenge(
        tenant_id=tenant["tenant_id"],
        host=host,
        token=token,
        method="dns",
        created_at=time.time(),
    )
    await audit_async(
        tenant,
        {"event": "ownership_challenge_created", "host": host},
    )
    return _challenge_body(host, token)


@router.post("/verify")
async def verify_target_ownership(
    req: OwnershipVerifyRequest,
    tenant: Tenant = Depends(require_auth),
    _csrf: bool = Depends(validate_csrf_token),
) -> dict[str, Any]:
    host = _normalized_host(req.host)
    challenge = await store.get_ownership_challenge(tenant["tenant_id"], host)
    if challenge is None:
        raise HTTPException(
            status_code=404,
            detail="no ownership challenge exists for this host; create one first",
        )
    verified, detail = await asyncio.to_thread(
        verify_ownership, host, str(challenge["token"]), method=req.method
    )
    if not verified:
        return {"host": host, "verified": False, "method": req.method, "detail": detail}
    verified_at = time.time()
    await store.mark_ownership_verified(
        tenant_id=tenant["tenant_id"],
        host=host,
        method=req.method,
        verified_at=verified_at,
    )
    await audit_async(
        tenant,
        {
            "event": "ownership_verified",
            "host": host,
            "method": req.method,
        },
    )
    return {
        "host": host,
        "verified": True,
        "method": req.method,
        "detail": detail,
        "verified_at": verified_at,
    }


@router.get("")
async def list_target_ownership(tenant: Tenant = Depends(require_auth)) -> dict[str, Any]:
    rows = await store.list_ownership_challenges(tenant["tenant_id"])
    items = [
        {
            "host": row["host"],
            "verified": bool(row["verified"]),
            "method": row["method"],
            "created_at": row["created_at"],
            "verified_at": row.get("verified_at"),
            "record_name": f"_ishastra-challenge.{row['host']}",
            "record_value": f"{CHALLENGE_PREFIX}{row['token']}",
            "http_url": f"https://{row['host']}/.well-known/ishastra-verification.txt",
            "http_value": row["token"],
        }
        for row in rows
    ]
    return {"count": len(items), "items": items}
