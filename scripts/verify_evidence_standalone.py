#!/usr/bin/env python3

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import sys
import zipfile
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

MANIFEST = "manifest.json"
SIGNATURE = "manifest.sig"
ALGORITHM = "Ed25519"
VERSION = 1
MAX_MEMBER_BYTES = 512 * 1024 * 1024
MAX_MEMBERS = 1000

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_B = None


def _xrecover(y: int, sign: int) -> int:
    if y >= _P:
        raise ValueError("point is not on the curve")
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = x * pow(2, (_P - 1) // 4, _P) % _P
    if (x * x - xx) % _P != 0:
        raise ValueError("point is not on the curve")
    if x & 1 != sign:
        x = _P - x
    return x


def _decode_point(raw: bytes) -> tuple[int, int, int, int]:
    if len(raw) != 32:
        raise ValueError("Ed25519 point must be 32 bytes")
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    sign = raw[31] >> 7
    x = _xrecover(y, sign)
    return x, y, 1, x * y % _P


def _base_point() -> tuple[int, int, int, int]:
    global _B
    if _B is None:
        _B = _decode_point(bytes.fromhex("58" + "66" * 31))
    return _B


def _point_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = 2 * t1 * t2 * _D % _P
    d = 2 * z1 * z2 % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return e * f % _P, g * h % _P, f * g % _P, e * h % _P


def _scalar_mult(scalar: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = (0, 1, 1, 0)
    addend = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def _point_equal(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p
    x2, y2, z2, _ = q
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def ed25519_verify(public_key: bytes, signature: bytes, message: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    r_raw = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    try:
        r_point = _decode_point(r_raw)
        a_point = _decode_point(public_key)
    except ValueError:
        return False
    k = int.from_bytes(hashlib.sha512(r_raw + public_key + message).digest(), "little") % _L
    left = _scalar_mult(s, _base_point())
    right = _point_add(r_point, _scalar_mult(k, a_point))
    return _point_equal(left, right)


def _b64url_decode(value: Any) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError("signature values must be non-empty base64url strings")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, binascii.Error):
        raise ValueError("value is not valid base64url") from None


def canonical_payload(document: dict[str, Any]) -> bytes:
    payload = {key: value for key, value in document.items() if key != "signature"}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def load_jwks(path: str) -> dict[str, bytes]:
    with open(path, encoding="utf-8") as stream:
        document = json.loads(stream.read())
    if not isinstance(document, dict) or not isinstance(document.get("keys"), list):
        raise ValueError("JWKS must be an object with a 'keys' list")
    keys: dict[str, bytes] = {}
    for entry in document["keys"]:
        if not isinstance(entry, dict):
            raise ValueError("JWKS key entries must be objects")
        kid = entry.get("kid")
        if entry.get("kty") != "OKP" or entry.get("crv") != "Ed25519":
            raise ValueError(f"JWKS key {kid!r} must be kty=OKP, crv=Ed25519")
        if not isinstance(kid, str) or not kid.strip():
            raise ValueError("JWKS key entries need a non-empty 'kid'")
        raw = _b64url_decode(entry.get("x"))
        if len(raw) != 32:
            raise ValueError(f"JWKS key {kid!r} must carry a 32-byte Ed25519 public key")
        keys[kid.strip()] = raw
    if not keys:
        raise ValueError("JWKS contains no keys")
    return keys


def _listed(host: str, patterns: list[str]) -> bool:
    host = host.strip().lower().strip(".")
    labels = host.split(".")
    for raw in patterns:
        pattern = str(raw).strip().lower().strip(".")
        if pattern.startswith("*."):
            suffix = pattern[2:].split(".")
            if len(labels) > len(suffix) and labels[-len(suffix) :] == suffix:
                return True
        elif host == pattern:
            return True
    return False


def _target_host_port(value: Any) -> tuple[str | None, int | None]:
    if not isinstance(value, str) or not value.strip():
        return None, None
    text = value.strip()
    if "://" in text:
        parsed = urlparse(text)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return None, None
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        return parsed.hostname.lower().rstrip("."), port
    if "/" in text:
        return None, None
    if text.count(":") == 1 and text.rsplit(":", 1)[1].isdigit():
        host, port = text.rsplit(":", 1)
        return host.lower().rstrip("."), int(port)
    return text.lower().rstrip("."), None


def _collect_targets(job: Any, sarif: Any) -> list[tuple[str, str | None, int | None]]:
    found: list[tuple[str, str | None, int | None]] = []

    def add(value: Any, source: str) -> None:
        host, port = _target_host_port(value)
        if host:
            found.append((source, host, port))

    if isinstance(job, dict):
        add(job.get("target"), "job.target")
        findings = job.get("findings") or []
        if isinstance(findings, list):
            for index, finding in enumerate(findings):
                if not isinstance(finding, dict):
                    continue
                add(finding.get("asset"), f"job.findings[{index}].asset")
                add(finding.get("location"), f"job.findings[{index}].location")
    if isinstance(sarif, dict):
        for run_index, run in enumerate(sarif.get("runs") or []):
            if not isinstance(run, dict):
                continue
            for result_index, result in enumerate(run.get("results") or []):
                if not isinstance(result, dict):
                    continue
                props = result.get("properties") or {}
                add(props.get("asset"), f"sarif.runs[{run_index}].results[{result_index}].asset")
                for location in result.get("locations") or []:
                    uri = (
                        ((location or {}).get("physicalLocation") or {})
                        .get("artifactLocation", {})
                        .get("uri")
                    )
                    if isinstance(uri, str) and "://" in uri:
                        add(uri, f"sarif.runs[{run_index}].results[{result_index}].location")
    return found


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed


def verify(bundle_path: str, jwks_path: str, *, check_expiry_at: str | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {"valid": False, "checks": {}, "violations": []}
    keys = load_jwks(jwks_path)
    result["checks"]["jwks"] = {"ok": True, "keys": len(keys)}

    try:
        archive = zipfile.ZipFile(bundle_path)
    except (OSError, zipfile.BadZipFile) as exc:
        result["violations"].append(f"bundle cannot be opened: {exc}")
        return result

    with archive:
        infos = archive.infolist()
        names = [info.filename for info in infos]
        if len(names) != len(set(names)):
            result["violations"].append("bundle contains duplicate entries")
            return result
        if len(names) > MAX_MEMBERS:
            result["violations"].append("bundle has too many entries")
            return result
        present = set(names)
        for required in (MANIFEST, SIGNATURE):
            if required not in present:
                result["violations"].append(f"bundle is missing {required}")
                return result
        try:
            manifest = json.loads(archive.read(MANIFEST))
            signature = json.loads(archive.read(SIGNATURE))
        except (json.JSONDecodeError, UnicodeDecodeError):
            result["violations"].append("bundle manifest is not valid JSON")
            return result
        if not isinstance(manifest, dict) or not isinstance(signature, dict):
            result["violations"].append("bundle manifest and signature must be JSON objects")
            return result
        if manifest.get("version") != VERSION:
            result["violations"].append(f"unsupported bundle version {manifest.get('version')!r}")
            return result
        if signature.get("alg") != ALGORITHM:
            result["violations"].append(f"unsupported signature algorithm {signature.get('alg')!r}")
            return result
        kid = signature.get("kid")
        if not isinstance(kid, str) or kid.strip() not in keys:
            result["violations"].append(f"bundle signing key {kid!r} is not in the JWKS")
            return result
        try:
            sig = _b64url_decode(signature.get("sig"))
        except ValueError as exc:
            result["violations"].append(str(exc))
            return result
        if not ed25519_verify(keys[kid.strip()], sig, canonical_payload(manifest)):
            result["violations"].append("bundle manifest signature does not verify")
            result["checks"]["manifest_signature"] = {"ok": False, "kid": kid.strip()}
            return result
        result["checks"]["manifest_signature"] = {"ok": True, "kid": kid.strip()}

        files = manifest.get("files")
        if not isinstance(files, dict) or not files:
            result["violations"].append("bundle manifest lists no files")
            return result
        member_errors: list[str] = []
        total = 0
        for name, meta in files.items():
            if name not in present:
                member_errors.append(f"missing member {name}")
                continue
            if not isinstance(meta, dict):
                member_errors.append(f"malformed manifest entry {name!r}")
                continue
            raw = archive.read(name)
            total += len(raw)
            if len(raw) != meta.get("size"):
                member_errors.append(f"{name} size does not match manifest")
            if hashlib.sha256(raw).hexdigest() != meta.get("sha256"):
                member_errors.append(f"{name} SHA-256 does not match manifest")
            if len(raw) > MAX_MEMBER_BYTES or total > MAX_MEMBER_BYTES * 2:
                member_errors.append("bundle exceeds the standalone verifier size limit")
                break
        unlisted = present - set(files) - {MANIFEST, SIGNATURE}
        if unlisted:
            member_errors.append(f"unlisted entries: {', '.join(sorted(unlisted))}")
        if names != [*files, MANIFEST, SIGNATURE]:
            member_errors.append("bundle member order does not match the manifest")
        if member_errors:
            result["violations"].extend(member_errors)
            result["checks"]["members"] = {"ok": False, "errors": member_errors}
            return result
        result["checks"]["members"] = {"ok": True, "files": len(files)}

        scope_doc = json.loads(archive.read("scope.json"))
        if not isinstance(scope_doc, dict):
            result["violations"].append("scope.json must be a JSON object")
            return result
        inline = scope_doc.get("signature")
        if inline is not None:
            if not isinstance(inline, dict) or inline.get("alg") != ALGORITHM:
                result["violations"].append("inline scope signature has an unsupported algorithm")
                return result
            inline_kid = inline.get("kid")
            if not isinstance(inline_kid, str) or inline_kid.strip() not in keys:
                result["violations"].append(f"inline scope signing key {inline_kid!r} is not in the JWKS")
                return result
            try:
                inline_sig = _b64url_decode(inline.get("sig"))
            except ValueError as exc:
                result["violations"].append(str(exc))
                return result
            if not ed25519_verify(keys[inline_kid.strip()], inline_sig, canonical_payload(scope_doc)):
                result["violations"].append("inline scope document signature does not verify")
                result["checks"]["scope_signature"] = {"ok": False, "kid": inline_kid.strip()}
                return result
            result["checks"]["scope_signature"] = {"ok": True, "kid": inline_kid.strip()}
        else:
            result["checks"]["scope_signature"] = {
                "ok": True,
                "present": False,
                "note": "no inline signature; manifest signature covers scope.json bytes",
            }

        include = scope_doc.get("include")
        exclude = scope_doc.get("exclude") or []
        allowed_ports = scope_doc.get("allowed_ports") or []
        if not isinstance(include, list) or not include:
            result["violations"].append("scope.json has no include list")
            return result
        if scope_doc.get("revoked") is True:
            result["violations"].append("scope.json is marked revoked")
            return result
        at = _parse_time(check_expiry_at) if check_expiry_at else None
        if check_expiry_at and at is None:
            result["violations"].append("--check-expiry-at must be an ISO 8601 timestamp")
            return result
        expires = _parse_time(scope_doc.get("expires_at"))
        if at and expires and expires < at:
            result["violations"].append(
                f"scope expired at {scope_doc.get('expires_at')} before {check_expiry_at}"
            )

        job = json.loads(archive.read("job.json")) if "job.json" in present else {}
        sarif = json.loads(archive.read("sarif.json")) if "sarif.json" in present else {}
        targets = _collect_targets(job, sarif)
        violations: list[str] = []
        checked = 0
        for source, host, port in targets:
            checked += 1
            if _listed(host, exclude):
                violations.append(f"{source}: {host} is explicitly excluded")
            elif not _listed(host, include):
                violations.append(f"{source}: {host} is not in scope.include")
            if port is not None and allowed_ports and port not in allowed_ports:
                violations.append(f"{source}: port {port} on {host} is not in scope.allowed_ports")
        result["checks"]["scope_compliance"] = {
            "ok": not violations,
            "targets_checked": checked,
            "include": len(include),
            "allowed_ports": allowed_ports,
            "violations": violations,
        }
        if violations:
            result["violations"].extend(violations)
            return result

    result["valid"] = True
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify an IshAstra evidence bundle offline (stdlib only)")
    parser.add_argument("--bundle", required=True, help="Evidence bundle zip")
    parser.add_argument("--jwks", required=True, help="Trusted JWKS JSON file")
    parser.add_argument("--check-expiry-at", default=None, help="ISO 8601 time to check scope expiry against")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    args = parser.parse_args(argv)

    try:
        outcome = verify(args.bundle, args.jwks, check_expiry_at=args.check_expiry_at)
    except (OSError, ValueError, json.JSONDecodeError, zipfile.BadZipFile) as exc:
        outcome = {"valid": False, "checks": {}, "violations": [str(exc)]}

    if args.json:
        print(json.dumps(outcome, indent=2, sort_keys=True))
    elif outcome["valid"]:
        checks = outcome["checks"]
        print(f"manifest signature: OK (kid={checks['manifest_signature']['kid']})")
        print(f"members: OK ({checks['members']['files']} files matched size and SHA-256)")
        scope_sig = checks["scope_signature"]
        print(
            "scope signature: OK (inline)"
            if scope_sig.get("present", True)
            else "scope signature: no inline signature (manifest signature covers scope.json)"
        )
        scope = checks["scope_compliance"]
        print(f"scope compliance: OK ({scope['targets_checked']} targets checked)")
        print("VALID: evidence bundle is signed, unmodified, and in scope")
    else:
        for violation in outcome["violations"]:
            print(f"INVALID: {violation}", file=sys.stderr)
    return 0 if outcome["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
