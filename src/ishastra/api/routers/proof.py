from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field

from ishastra import proof
from ishastra.core.redaction import redact_text

router = APIRouter(prefix="/api")


MAX_REPORTED_ERRORS = 20
MAX_ERROR_CHARS = 500


class VerifyRequest(BaseModel):
    proof: dict[str, Any] = Field(..., description="The proof pack JSON")
    trusted_issuer: str = Field(default="", max_length=128, description="Pin the issuer public key")
    trusted_gate: str = Field(default="", max_length=128, description="Pin the gate public key")


@router.post("/proof/verify")
def verify_proof(req: VerifyRequest) -> dict[str, Any]:
    report = proof.verify_pack(
        req.proof,
        trusted_issuer=req.trusted_issuer or None,
        trusted_gate=req.trusted_gate or None,
    )
    return {
        "ok": report["ok"],
        "checks": report["checks"],
        "summary": report["summary"],
        "errors": [
            redact_text(str(error))[:MAX_ERROR_CHARS] for error in report["errors"][:MAX_REPORTED_ERRORS]
        ],
        "verified_at": time.time(),
    }
