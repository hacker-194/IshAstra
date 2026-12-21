from __future__ import annotations

import base64
import binascii
import json
import os
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SIGNATURE_FIELD = "signature"
SIGNATURE_ALG = "Ed25519"
DEFAULT_MAX_AGE_SECONDS = 86_400


CLOCK_SKEW = timedelta(minutes=5)
_ED25519_PUBLIC_BYTES = 32
_MAX_KID = 128


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(value: Any) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError("signature values must be non-empty base64url strings")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, binascii.Error):
        raise ValueError("value is not valid base64url") from None


def canonical_payload(document: dict[str, Any]) -> bytes:
    if not isinstance(document, dict):
        raise ValueError("scope document must be a JSON object")
    payload = {key: value for key, value in document.items() if key != SIGNATURE_FIELD}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def is_signed(document: dict[str, Any]) -> bool:
    return isinstance(document, dict) and isinstance(document.get(SIGNATURE_FIELD), dict)


def public_jwk(private_key: Ed25519PrivateKey, kid: str) -> dict[str, str]:
    if not isinstance(kid, str) or not kid.strip() or len(kid) > _MAX_KID:
        raise ValueError(f"kid must be a non-empty string of at most {_MAX_KID} characters")
    public_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": kid.strip(),
        "x": _b64url_encode(public_raw),
    }


def generate_keypair(kid: str) -> tuple[bytes, dict[str, str]]:
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return pem, public_jwk(key, kid)


def rotate_keypair(kid: str, private_key_path: Path | str, jwks_path: Path | str) -> dict[str, str]:
    private_path = Path(private_key_path)
    public_path = Path(jwks_path)
    if private_path.resolve() == public_path.resolve():
        raise ValueError("private key and JWKS paths must be different")
    if private_path.exists():
        raise ValueError(f"private key already exists: {private_path}")
    try:
        jwks = json.loads(public_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"JWKS {public_path} cannot be read: {exc}") from None
    except json.JSONDecodeError as exc:
        raise ValueError(f"JWKS {public_path} is not valid JSON: {exc.msg}") from None
    keys = parse_jwks(jwks)
    pem, jwk = generate_keypair(kid)
    if jwk["kid"] in keys:
        raise ValueError(f"JWKS already contains kid {jwk['kid']!r}")
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    _write_private_key_exclusive(private_path, pem)
    _write_jwks(public_path, {**jwks, "keys": [*jwks["keys"], jwk]})
    return jwk


def _write_private_key_exclusive(path: Path, data: bytes) -> None:
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temp_path = Path(temporary)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp_path, 0o600)
        os.link(temp_path, path)
    except FileExistsError:
        raise ValueError(f"private key already exists: {path}") from None
    finally:
        temp_path.unlink(missing_ok=True)


def _write_jwks(path: Path, jwks: dict[str, Any]) -> None:
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temp_path = Path(temporary)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(jwks, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, path)
    finally:
        temp_path.unlink(missing_ok=True)


def parse_jwks(data: Any) -> dict[str, Ed25519PublicKey]:
    if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
        raise ValueError("JWKS must be an object with a 'keys' list")
    keys: dict[str, Ed25519PublicKey] = {}
    for entry in data["keys"]:
        if not isinstance(entry, dict):
            raise ValueError("JWKS key entries must be objects")
        kid = entry.get("kid")
        if entry.get("kty") != "OKP" or entry.get("crv") != "Ed25519":
            raise ValueError(f"JWKS key {kid!r} must be kty=OKP, crv=Ed25519")
        if not isinstance(kid, str) or not kid.strip() or len(kid) > _MAX_KID:
            raise ValueError(f"JWKS key entries need a non-empty 'kid' of at most {_MAX_KID} characters")
        raw = _b64url_decode(entry.get("x"))
        if len(raw) != _ED25519_PUBLIC_BYTES:
            raise ValueError(f"JWKS key {kid!r} must carry a {_ED25519_PUBLIC_BYTES}-byte Ed25519 public key")
        keys[kid.strip()] = Ed25519PublicKey.from_public_bytes(raw)
    if not keys:
        raise ValueError("JWKS contains no keys; a key set that can verify nothing must not be installed")
    return keys


def load_jwks(path: Path | str) -> dict[str, Ed25519PublicKey]:
    document = Path(path)
    try:
        data = json.loads(document.read_text())
    except OSError as exc:
        raise ValueError(f"JWKS {document} cannot be read: {exc}") from None
    except json.JSONDecodeError as exc:
        raise ValueError(f"JWKS {document} is not valid JSON: {exc.msg}") from None
    try:
        return parse_jwks(data)
    except ValueError as exc:
        raise ValueError(f"JWKS {document}: {exc}") from None


def key_set(source: dict[str, Any] | Path | str) -> dict[str, Ed25519PublicKey]:
    return parse_jwks(source) if isinstance(source, dict) else load_jwks(Path(source))


def load_private_key_file(path: Path | str) -> Ed25519PrivateKey:
    document = Path(path)
    try:
        raw = document.read_bytes()
    except OSError as exc:
        raise ValueError(f"signing key {document} cannot be read: {exc}") from None
    try:
        key = serialization.load_pem_private_key(raw, password=None)
    except (ValueError, TypeError) as exc:
        raise ValueError(
            f"signing key {document} is not a readable unencrypted PEM private key: {exc}"
        ) from None
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"signing key {document} must be Ed25519, not {type(key).__name__}")
    return key


def sign_document(
    document: dict[str, Any],
    private_key: Ed25519PrivateKey,
    kid: str,
    *,
    issued_at: datetime | str | None = None,
) -> dict[str, Any]:
    stamp = issued_at if issued_at is not None else datetime.now(UTC)
    if isinstance(stamp, datetime):
        stamp = (stamp.replace(tzinfo=UTC) if stamp.tzinfo is None else stamp).isoformat()
    signed = {key: value for key, value in document.items() if key != SIGNATURE_FIELD}
    signed["issued_at"] = str(stamp).strip()
    signed[SIGNATURE_FIELD] = {
        "alg": SIGNATURE_ALG,
        "kid": kid.strip(),
        "sig": _b64url_encode(private_key.sign(canonical_payload(signed))),
    }
    return signed


def verify_document(
    document: dict[str, Any],
    keys: dict[str, Ed25519PublicKey],
    *,
    max_age: int | None = DEFAULT_MAX_AGE_SECONDS,
    now: datetime | None = None,
) -> str:
    block = document.get(SIGNATURE_FIELD) if isinstance(document, dict) else None
    if not isinstance(block, dict):
        raise ValueError("scope document is not signed and a signing key set is configured")
    if block.get("alg") != SIGNATURE_ALG:
        raise ValueError(f"unsupported scope signature algorithm {block.get('alg')!r}")
    kid = block.get("kid")
    if not isinstance(kid, str) or not kid.strip():
        raise ValueError("scope signature is missing a key id (kid)")
    key = keys.get(kid.strip())
    if key is None:
        raise ValueError(
            f"scope signature key {kid!r} is not in the configured key set (rotated out or never published)"
        )
    try:
        key.verify(_b64url_decode(block.get("sig")), canonical_payload(document))
    except InvalidSignature:
        raise ValueError(
            f"scope document signature does not verify under key {kid!r}; the document was modified"
        ) from None
    except ValueError as exc:
        raise ValueError(f"scope signature is malformed: {exc}") from None
    if max_age is not None:
        _check_freshness(document, max_age=max_age, now=now)
    return kid.strip()


def _check_freshness(document: dict[str, Any], *, max_age: int, now: datetime | None) -> None:
    issued = document.get("issued_at")
    if not isinstance(issued, str) or not issued.strip():
        raise ValueError("scope document has no issued_at, so an older signed copy could be replayed")
    try:
        issued_at = datetime.fromisoformat(issued.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("issued_at must be a valid ISO 8601 timestamp") from None
    if issued_at.tzinfo is None:
        raise ValueError("issued_at must carry a timezone (Z or an offset)")
    current = now or datetime.now(UTC)
    if issued_at > current + CLOCK_SKEW:
        raise ValueError(f"scope document issued_at {issued} is in the future")
    age = (current - issued_at).total_seconds()
    if age > max_age:
        raise ValueError(
            f"scope document is stale: signed {int(age)}s ago, the limit is {max_age}s; re-sign it"
        )
