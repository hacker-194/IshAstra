"""Capability tokens for worker authorization.

Ed25519-signed tokens binding a worker to one job, scope and policy, with a
15-minute maximum TTL and database-backed revocation. This package re-exports
the token, issuer, revocation and verifier modules.
"""

from ishastra.security.capabilities.issuer import (
    CapabilityIssuer,
    IssuerConfig,
)
from ishastra.security.capabilities.revocation import (
    REVOCATION_TABLE_PG,
    REVOCATION_TABLE_SQLITE,
    RevocationEntry,
    RevocationList,
)
from ishastra.security.capabilities.token import (
    CAPABILITY_VERSION,
    MAX_TTL_SECONDS,
    CapabilityToken,
    canonical,
    create_capability_token,
    fingerprint,
    new_keypair,
    public_key,
    sign,
    verify_signature,
)
from ishastra.security.capabilities.verifier import (
    CapabilityVerifier,
    VerificationResult,
)

__all__ = [
    "CAPABILITY_VERSION",
    "MAX_TTL_SECONDS",
    "CapabilityToken",
    "create_capability_token",
    "fingerprint",
    "new_keypair",
    "public_key",
    "sign",
    "verify_signature",
    "canonical",
    "IssuerConfig",
    "CapabilityIssuer",
    "RevocationList",
    "RevocationEntry",
    "REVOCATION_TABLE_SQLITE",
    "REVOCATION_TABLE_PG",
    "VerificationResult",
    "CapabilityVerifier",
]
