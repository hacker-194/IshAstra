from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)


def b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def b64decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def new_keypair() -> tuple[str, str]:
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return b64encode(private), b64encode(public)


def public_key(private_key: str) -> str:
    try:
        key = Ed25519PrivateKey.from_private_bytes(b64decode(private_key))
    except (ValueError, TypeError) as exc:
        raise ValueError(f"invalid Ed25519 private key: {exc}") from None
    return b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def fingerprint(public: str) -> str:
    try:
        return hashlib.sha256(b64decode(public)).hexdigest()[:32]
    except (ValueError, TypeError) as exc:
        raise ValueError(f"invalid Ed25519 public key: {exc}") from None


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sign_bytes(payload: bytes, private_key: str) -> str:
    key = Ed25519PrivateKey.from_private_bytes(b64decode(private_key))
    return b64encode(key.sign(payload))


def verify_bytes(payload: bytes, signature: str, public: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(b64decode(public)).verify(b64decode(signature), payload)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def sign(payload: Any, private_key: str) -> str:
    return sign_bytes(canonical(payload), private_key)


def verify_signature(payload: Any, signature: str, public: str) -> bool:
    return verify_bytes(canonical(payload), signature, public)
