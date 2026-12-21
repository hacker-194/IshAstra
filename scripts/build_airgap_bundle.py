#!/usr/bin/env python3

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _run(cmd: list[str], *, cwd: Path | None = None) -> str:
    result = subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True)
    return result.stdout.strip()


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _safe_name(image: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in image) + ".tar"


def _inspect_image(image: str) -> str:
    return _run(["docker", "image", "inspect", image, "--format", "{{.Id}}"])


def _save_image(image: str, target: Path) -> str:
    target.parent.mkdir(parents=True, exist_ok=True)
    _run(["docker", "save", "-o", str(target), image])
    return _inspect_image(image)


def _app_packages(image: str) -> list[dict[str, str]]:
    code = (
        "import importlib.metadata, json\n"
        "out=[]\n"
        "for d in importlib.metadata.distributions():\n"
        "    n=(d.metadata['Name'] or '').strip()\n"
        "    v=(d.version or '').strip()\n"
        "    lic=(d.metadata.get('License') or '').strip() or 'NOASSERTION'\n"
        "    if n: out.append({'name':n,'version':v,'license':lic})\n"
        "print(json.dumps(out))\n"
    )
    output = _run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--entrypoint",
            "/opt/venv/bin/python",
            image,
            "-c",
            code,
        ]
    )
    return json.loads(output) if output else []


def _spdx(version: str, image_digests: dict[str, str], packages: list[dict[str, str]]) -> dict[str, Any]:
    seen: set[tuple[str, str]] = set()
    spdx_packages: list[dict[str, Any]] = []
    for pkg in packages:
        name = pkg["name"].strip()
        pkg_version = pkg["version"].strip()
        if not name or (name.lower(), pkg_version) in seen:
            continue
        seen.add((name.lower(), pkg_version))
        spdx_packages.append(
            {
                "SPDXID": f"SPDXRef-Package-{name}-{pkg_version}".replace(" ", "-"),
                "name": name,
                "versionInfo": pkg_version,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": (pkg.get("license") or "NOASSERTION").replace("\n", " ")[:200],
                "supplier": "NOASSERTION",
            }
        )
    for image, digest in sorted(image_digests.items()):
        checksum = digest.removeprefix("sha256:")
        spdx_packages.append(
            {
                "SPDXID": f"SPDXRef-Container-{_safe_name(image).removesuffix('.tar')}".replace(":", "-"),
                "name": image,
                "versionInfo": "image",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "NOASSERTION",
                "supplier": "NOASSERTION",
                "checksums": [{"algorithm": "SHA256", "checksumValue": checksum}]
                if len(checksum) == 64
                else [],
            }
        )
    spdx_packages.sort(key=lambda item: item["name"].lower())
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"ishastra-airgap-{version}-sbom",
        "documentNamespace": f"https://ishastra.dev/sbom/airgap/{uuid.uuid4()}",
        "creationInfo": {
            "created": datetime.now(UTC).isoformat(timespec="seconds"),
            "creators": ["Tool: ishastra-airgap-builder"],
            "comment": (
                "Python packages from the app image venv plus container image digests; "
                "OS packages are not enumerated by this builder."
            ),
        },
        "packages": spdx_packages,
    }


def _compose_for_airgap(
    *, app_image: str, postgres_image: str, redis_image: str, caddy_image: str
) -> dict[str, Any]:
    data = yaml.safe_load((ROOT / "deploy" / "single-host" / "compose.yaml").read_text())
    services = data.get("services") or {}
    for name, service in services.items():
        if not isinstance(service, dict):
            continue
        image = str(service.get("image") or "")
        if name in {"postgres"} or image.startswith("postgres:"):
            service["image"] = postgres_image
        elif name in {"redis"} or image.startswith("redis:"):
            service["image"] = redis_image
        elif name in {"caddy"} or image.startswith("caddy:"):
            service["image"] = caddy_image
        else:
            service["image"] = app_image
        service.pop("build", None)
        service["pull_policy"] = "never"
        volumes = service.get("volumes")
        if isinstance(volumes, list):
            service["volumes"] = [
                str(volume).replace("../postgres/initdb", "./postgres/initdb") for volume in volumes
            ]
    return data


def _provenance(
    *,
    version: str,
    subjects: list[dict[str, Any]],
    source_uri: str,
    commit: str,
    builder_id: str,
    started: str,
) -> dict[str, Any]:
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subjects,
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://ishastra.dev/build/airgap/v1",
                "externalParameters": {"version": version, "artifact": "airgap-tarball"},
                "resolvedDependencies": [
                    {"uri": source_uri, "digest": {"gitCommit": commit}} if commit else {"uri": source_uri}
                ],
            },
            "runDetails": {
                "builder": {"id": builder_id},
                "metadata": {
                    "invocationId": str(uuid.uuid4()),
                    "startedOn": started,
                    "finishedOn": datetime.now(UTC).isoformat(timespec="seconds"),
                },
            },
        },
    }


def _write_checksums(root: Path, output: Path, *, exclude: set[str]) -> None:
    lines = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if rel in exclude:
            continue
        lines.append(f"{_sha256_file(path)}  {rel}")
    output.write_text("\n".join(lines) + "\n")


def _make_tarball(staging: Path, bundle_root: str, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(target, "w:gz") as archive:
        archive.add(staging, arcname=bundle_root, recursive=True)


def build(args: argparse.Namespace) -> dict[str, Any]:
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    version = args.version
    app_image = args.app_image
    image_map = {
        "app": app_image,
        "postgres": args.postgres_image,
        "redis": args.redis_image,
        "caddy": args.caddy_image,
    }
    started = datetime.now(UTC).isoformat(timespec="seconds")
    with tempfile.TemporaryDirectory(prefix="ishastra-airgap-") as temporary:
        staging = Path(temporary) / f"ishastra-airgap-{version}"
        staging.mkdir(parents=True)

        compose = _compose_for_airgap(
            app_image=app_image,
            postgres_image=args.postgres_image,
            redis_image=args.redis_image,
            caddy_image=args.caddy_image,
        )
        (staging / "compose.yaml").write_text(yaml.safe_dump(compose, sort_keys=False))
        shutil.copy2(ROOT / "deploy" / "single-host" / "Caddyfile", staging / "Caddyfile")
        shutil.copy2(ROOT / "deploy" / "single-host" / ".env.example", staging / ".env.example")
        shutil.copytree(ROOT / "deploy" / "postgres" / "initdb", staging / "postgres" / "initdb")
        shutil.copy2(ROOT / "scope.example.json", staging / "scope.example.json")
        runbook = ROOT / "docs" / "runbooks" / "airgap-install.md"
        if runbook.exists():
            shutil.copy2(runbook, staging / "AIRGAP-INSTALL.md")
        if (ROOT / "LICENSE").exists():
            shutil.copy2(ROOT / "LICENSE", staging / "LICENSE")

        image_digests: dict[str, str] = {}
        image_entries: list[dict[str, str]] = []
        for role, image in image_map.items():
            tar_path = staging / "images" / _safe_name(image)
            digest = _save_image(image, tar_path)
            image_digests[image] = digest
            image_entries.append(
                {
                    "role": role,
                    "image": image,
                    "tar": f"images/{_safe_name(image)}",
                    "image_id": digest,
                }
            )
        (staging / "images" / "images.json").write_text(
            json.dumps({"images": image_entries}, indent=2, sort_keys=True) + "\n"
        )

        packages = _app_packages(app_image)
        sbom = _spdx(version, image_digests, packages)
        sbom_text = json.dumps(sbom, indent=2, sort_keys=True) + "\n"
        (staging / "SBOM.spdx.json").write_text(sbom_text)

        _write_checksums(staging, staging / "SHA256SUMS", exclude={"SHA256SUMS"})

        bundle_root = f"ishastra-airgap-{version}"
        tarball = out_dir / f"{bundle_root}.tar.gz"
        _make_tarball(staging, bundle_root, tarball)
        tarball_hash = _sha256_file(tarball)
        checksum_file = out_dir / f"{bundle_root}.tar.gz.sha256"
        checksum_file.write_text(f"{tarball_hash}  {tarball.name}\n")
        (out_dir / f"{bundle_root}.spdx.json").write_text(sbom_text)

        provenance = _provenance(
            version=version,
            subjects=[
                {"name": tarball.name, "digest": {"sha256": tarball_hash}},
                {
                    "name": f"{bundle_root}.spdx.json",
                    "digest": {"sha256": _sha256_file(out_dir / f"{bundle_root}.spdx.json")},
                },
            ],
            source_uri=args.source_uri,
            commit=args.commit,
            builder_id=args.builder_id,
            started=started,
        )
        provenance_path = out_dir / f"{bundle_root}.provenance.intoto.jsonl"
        provenance_path.write_text(json.dumps(provenance, sort_keys=True) + "\n")

        signed = False
        if args.sign_key:
            private_key = serialization.load_pem_private_key(Path(args.sign_key).read_bytes(), password=None)
            if not isinstance(private_key, Ed25519PrivateKey):
                raise SystemExit("--sign-key must be an unencrypted Ed25519 PEM private key")
            signature = private_key.sign(checksum_file.read_bytes())
            (out_dir / f"{checksum_file.name}.sig").write_text(_b64url(signature) + "\n")
            public_raw = private_key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
            )
            jwks = {
                "keys": [
                    {
                        "kty": "OKP",
                        "crv": "Ed25519",
                        "kid": args.kid,
                        "x": _b64url(public_raw),
                    }
                ]
            }
            (out_dir / f"{checksum_file.name}.jwks.json").write_text(json.dumps(jwks, indent=2) + "\n")
            signed = True

        return {
            "tarball": str(tarball),
            "sha256": tarball_hash,
            "sbom_packages": len(sbom["packages"]),
            "images": image_entries,
            "signed": signed,
            "provenance": str(provenance_path),
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the IshAstra offline air-gap bundle")
    parser.add_argument("--out-dir", default="dist/airgap")
    parser.add_argument("--version", default="4.0.2")
    parser.add_argument("--app-image", default="ishastra:4.0.2")
    parser.add_argument("--postgres-image", default="postgres:16-alpine")
    parser.add_argument("--redis-image", default="redis:7-alpine")
    parser.add_argument("--caddy-image", default="caddy:2-alpine")
    parser.add_argument(
        "--sign-key", default="", help="Optional Ed25519 PEM key to sign the tarball checksum file"
    )
    parser.add_argument("--kid", default="airgap-release")
    parser.add_argument("--source-uri", default="https://github.com/hacker-194/IshAstra")
    parser.add_argument("--commit", default=os.environ.get("GITHUB_SHA", ""))
    parser.add_argument("--builder-id", default="local-unsigned-builder")
    args = parser.parse_args(argv)
    summary = build(args)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
