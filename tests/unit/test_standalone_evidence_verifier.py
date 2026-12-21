from __future__ import annotations

import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ishastra.core.bundle import build_bundle
from ishastra.core.scope_signing import public_jwk

ROOT = Path(__file__).resolve().parents[2]
VERIFIER = ROOT / "scripts" / "verify_evidence_standalone.py"


def _bundle(tmp_path: Path, *, target: str = "https://app.example.com/") -> tuple[Path, Path]:
    key = Ed25519PrivateKey.generate()
    jwk = public_jwk(key, "test-key")
    keys_path = tmp_path / "jwks.json"
    keys_path.write_text(json.dumps({"keys": [jwk]}))
    scope = {
        "version": 2,
        "program": "Test engagement",
        "authorized_by": "CISO",
        "authorization_ref": "AUTH-1",
        "include": ["*.example.com"],
        "exclude": ["dev.example.com"],
        "allowed_ports": [443],
        "expires_at": "2099-01-01T00:00:00Z",
    }
    job = {
        "id": "job-test",
        "target": target,
        "state": "completed",
        "findings": [{"asset": "app.example.com", "location": target}],
    }
    data = build_bundle(
        job=job,
        audit=[],
        scope_document=scope,
        private_key=key,
        kid="test-key",
    )
    bundle_path = tmp_path / "evidence.zip"
    bundle_path.write_bytes(data)
    return bundle_path, keys_path


def _run(bundle: Path, jwks: Path) -> subprocess.CompletedProcess[str]:
    env = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
    return subprocess.run(
        [sys.executable, str(VERIFIER), "--bundle", str(bundle), "--jwks", str(jwks), "--json"],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(bundle.parent),
    )


def test_standalone_verifier_passes_without_ishastra_import(tmp_path: Path) -> None:
    bundle, jwks = _bundle(tmp_path)
    completed = _run(bundle, jwks)
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["valid"] is True
    assert payload["checks"]["manifest_signature"]["ok"] is True
    assert payload["checks"]["scope_compliance"]["targets_checked"] >= 1


def test_standalone_verifier_rejects_tampered_member(tmp_path: Path) -> None:
    bundle, jwks = _bundle(tmp_path)
    with zipfile.ZipFile(bundle) as archive:
        infos = archive.infolist()
        contents = {info.filename: archive.read(info.filename) for info in infos}
    contents["job.json"] = contents["job.json"].replace(b"app.example.com", b"evil.example.com")
    with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as archive:
        for info in infos:
            archive.writestr(info.filename, contents[info.filename])
    completed = _run(bundle, jwks)
    assert completed.returncode == 1
    payload = json.loads(completed.stdout)
    assert payload["valid"] is False
    assert any("does not match" in item or "SHA-256" in item for item in payload["violations"])


def test_standalone_verifier_rejects_out_of_scope_target(tmp_path: Path) -> None:
    bundle, jwks = _bundle(tmp_path, target="https://evil.test/")
    completed = _run(bundle, jwks)
    assert completed.returncode == 1
    payload = json.loads(completed.stdout)
    assert payload["valid"] is False
    assert any("not in scope.include" in item for item in payload["violations"])


def test_standalone_verifier_rejects_wrong_key(tmp_path: Path) -> None:
    bundle, jwks = _bundle(tmp_path)
    other = public_jwk(Ed25519PrivateKey.generate(), "other-key")
    jwks.write_text(json.dumps({"keys": [other]}))
    completed = _run(bundle, jwks)
    assert completed.returncode == 1
    payload = json.loads(completed.stdout)
    assert payload["valid"] is False
    assert any("not in the JWKS" in item for item in payload["violations"])
