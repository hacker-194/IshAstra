from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from typing import Any

from ishastra.security.ed25519 import (
    canonical,
    fingerprint,
    new_keypair,
    public_key,
    sign,
    verify_signature,
)

CAPABILITY_VERSION = "ishastra-capability/1"

DEFAULT_AUDIENCE = "ishastra-egress-gateway"

MAX_TTL_SECONDS = 15 * 60

__all__ = [
    "CAPABILITY_VERSION",
    "DEFAULT_AUDIENCE",
    "MAX_TTL_SECONDS",
    "CapabilityToken",
    "canonical",
    "create_capability_token",
    "fingerprint",
    "new_keypair",
    "public_key",
    "sign",
    "verify_signature",
]

PRIVATE_KEY_PREFIX = "ishastra-capability-private:"
PUBLIC_KEY_PREFIX = "ishastra-capability-public:"


@dataclass(frozen=True)
class CapabilityToken:
    jti: str
    iat: float
    exp: float

    tenant_id: str
    engagement_id: str
    job_id: str

    targets: tuple[str, ...]
    pinned_ips: tuple[str, ...]
    allowed_ports: tuple[int, ...]
    allowed_protocols: tuple[str, ...]
    allowed_tools: tuple[str, ...]

    policy_hash: str
    rules_of_engagement_hash: str

    request_budget: int
    bandwidth_limit_mb: int

    issuer: str
    version: str = CAPABILITY_VERSION
    audience: str = DEFAULT_AUDIENCE
    signature: str = ""

    def __post_init__(self) -> None:
        if not self.jti:
            raise ValueError("jti is required")
        if self.exp <= self.iat:
            raise ValueError("exp must be after iat")
        if self.exp - self.iat > MAX_TTL_SECONDS:
            raise ValueError(f"TTL exceeds maximum {MAX_TTL_SECONDS}s")
        if not self.tenant_id or not self.engagement_id or not self.job_id:
            raise ValueError("tenant_id, engagement_id, job_id are required")
        if not self.targets:
            raise ValueError("targets cannot be empty")
        if self.request_budget <= 0:
            raise ValueError("request_budget must be positive")
        if not self.policy_hash:
            raise ValueError("policy_hash is required")
        if not self.rules_of_engagement_hash:
            raise ValueError("rules_of_engagement_hash is required")
        if not self.issuer:
            raise ValueError("issuer is required")
        if not self.version:
            raise ValueError("version is required")
        if not self.audience:
            raise ValueError("audience is required")

    def body(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "audience": self.audience,
            "jti": self.jti,
            "iat": self.iat,
            "exp": self.exp,
            "tenant_id": self.tenant_id,
            "engagement_id": self.engagement_id,
            "job_id": self.job_id,
            "targets": self.targets,
            "pinned_ips": self.pinned_ips,
            "allowed_ports": self.allowed_ports,
            "allowed_protocols": self.allowed_protocols,
            "allowed_tools": self.allowed_tools,
            "policy_hash": self.policy_hash,
            "rules_of_engagement_hash": self.rules_of_engagement_hash,
            "request_budget": self.request_budget,
            "bandwidth_limit_mb": self.bandwidth_limit_mb,
            "issuer": self.issuer,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self.body(), "signature": self.signature}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CapabilityToken:
        try:
            return cls(
                jti=str(data["jti"]),
                iat=float(data["iat"]),
                exp=float(data["exp"]),
                tenant_id=str(data["tenant_id"]),
                engagement_id=str(data["engagement_id"]),
                job_id=str(data["job_id"]),
                targets=tuple(str(t) for t in data.get("targets", [])),
                pinned_ips=tuple(str(ip) for ip in data.get("pinned_ips", [])),
                allowed_ports=tuple(int(p) for p in data.get("allowed_ports", [])),
                allowed_protocols=tuple(str(p) for p in data.get("allowed_protocols", [])),
                allowed_tools=tuple(str(t) for t in data.get("allowed_tools", [])),
                policy_hash=str(data["policy_hash"]),
                rules_of_engagement_hash=str(data["rules_of_engagement_hash"]),
                request_budget=int(data["request_budget"]),
                bandwidth_limit_mb=int(data["bandwidth_limit_mb"]),
                issuer=str(data["issuer"]),
                version=str(data.get("version", CAPABILITY_VERSION)),
                audience=str(data.get("audience", DEFAULT_AUDIENCE)),
                signature=str(data.get("signature", "")),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"malformed capability token: {exc}") from None

    def sign(self, private_key: str) -> CapabilityToken:
        if self.signature:
            raise ValueError("token already signed")
        body = self.body()
        if self.issuer != fingerprint(public_key(private_key)):
            raise ValueError("issuer fingerprint does not match private key")
        sig = sign(body, private_key)
        return CapabilityToken(**{**body, "signature": sig})

    def verify(self, public_key: str, *, now: float | None = None) -> tuple[bool, str]:
        if not self.signature:
            return False, "token is not signed"
        if not verify_signature(self.body(), self.signature, public_key):
            return False, "signature verification failed"
        moment = time.time() if now is None else now
        if moment < self.iat:
            return False, f"token not yet valid (iat: {self.iat})"
        if moment >= self.exp:
            return False, f"token expired at {self.exp}"
        if self.issuer != fingerprint(public_key):
            return False, f"issuer mismatch: expected {fingerprint(public_key)}, got {self.issuer}"
        return True, ""

    def is_expired(self, now: float | None = None) -> bool:
        moment = time.time() if now is None else now
        return moment >= self.exp

    def remaining_ttl(self, now: float | None = None) -> float:
        moment = time.time() if now is None else now
        return self.exp - moment


def create_capability_token(
    *,
    tenant_id: str,
    engagement_id: str,
    job_id: str,
    targets: list[str],
    pinned_ips: list[str],
    allowed_ports: list[int],
    allowed_protocols: list[str],
    allowed_tools: list[str],
    policy_hash: str,
    rules_of_engagement_hash: str,
    request_budget: int,
    bandwidth_limit_mb: int,
    issuer_private_key: str,
    ttl_seconds: int = MAX_TTL_SECONDS,
) -> CapabilityToken:
    if ttl_seconds > MAX_TTL_SECONDS:
        raise ValueError(f"TTL {ttl_seconds}s exceeds maximum {MAX_TTL_SECONDS}s")
    if ttl_seconds <= 0:
        raise ValueError("TTL must be positive")

    now = time.time()
    token = CapabilityToken(
        jti=uuid.uuid4().hex,
        iat=now,
        exp=now + ttl_seconds,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        job_id=job_id,
        targets=tuple(targets),
        pinned_ips=tuple(pinned_ips),
        allowed_ports=tuple(allowed_ports),
        allowed_protocols=tuple(allowed_protocols),
        allowed_tools=tuple(allowed_tools),
        policy_hash=policy_hash,
        rules_of_engagement_hash=rules_of_engagement_hash,
        request_budget=request_budget,
        bandwidth_limit_mb=bandwidth_limit_mb,
        issuer=fingerprint(public_key(issuer_private_key)),
    )
    return token.sign(issuer_private_key)
