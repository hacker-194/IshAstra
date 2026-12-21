# Air-gapped install (10 minutes, no network)

This guide installs IshAstra from the offline bundle
`ishastra-airgap-<version>.tar.gz`. It needs Docker and Docker Compose only.
The bundle contains all four images, a generated `compose.yaml` with
`pull_policy: never`, PostgreSQL initdb scripts, `.env.example`, SBOM,
checksums and provenance. Nothing is fetched from the internet.

## 1. Verify the bundle before you unpack it

On a connected machine that has the trusted JWKS, or on an offline auditor
laptop with the sidecar files:

```bash
sha256sum -c ishastra-airgap-4.0.2.tar.gz.sha256
python3 - <<'PY'
import base64, json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
jwk = json.loads(Path("ishastra-airgap-4.0.2.tar.gz.sha256.jwks.json").read_text())["keys"][0]
key = Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(jwk["x"] + "=="))
sig = base64.urlsafe_b64decode(Path("ishastra-airgap-4.0.2.tar.gz.sha256.sig").read_text().strip() + "==")
key.verify(sig, Path("ishastra-airgap-4.0.2.tar.gz.sha256").read_bytes())
print("checksum signature OK")
PY
```

If you received the bundle through GitHub Releases, also verify the Sigstore
bundle or `SHA256SUMS` signature from that release, and check the in-toto
provenance file subject digest matches the tarball.

## 2. Unpack and load the images

```bash
tar -xzf ishastra-airgap-4.0.2.tar.gz
cd ishastra-airgap-4.0.2
sha256sum -c SHA256SUMS
for image in images/*.tar; do docker load -i "$image"; done
```

Confirm the loaded images are present. No pull happens in later steps:

```bash
docker image ls | grep -E 'ishastra|postgres:16-alpine|redis:7-alpine|caddy:2-alpine'
```

## 3. Prepare configuration (no secrets in the bundle)

Copy the bundled example env file and fill it with strong values:

```bash
cp .env.example .env
```

The required values are `POSTGRES_PASSWORD`, `ISHASTRA_APP_PASSWORD`,
`ISHASTRA_API_KEY`, `ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_ENCRYPTION_KEY`,
`SITE_ADDRESS`. Never put real secrets in the tarball.

Place a signed scope and its public JWKS next to `compose.yaml` as
`scope.json` and `scope-jwks.json`. `scope.example.json` is a template only;
it is not a production authorization. Generate and sign the real scope on an
offline key host with the `ishastra scope-keygen`, `scope-sign` commands, or
copy the approved scope from your engagement owner.

## 4. Start the stack offline

```bash
docker compose --env-file .env up -d --pull never
docker compose --env-file .env ps
curl -fsS http://127.0.0.1:8000/api/health
curl -fsS http://127.0.0.1:8000/api/ready
```

The `migrate` service must finish with exit code 0; `ishastra` starts after it.
If you expose Caddy on ports 80/443, use the `SITE_ADDRESS` in `.env`.

## 5. Prove offline behaviour

Stop outbound network access for the Docker network, or run the smoke test on
an isolated host. Confirm:

```bash
docker run --rm --network none --entrypoint /opt/venv/bin/ishastra ishastra:4.0.2 --version
docker compose --env-file .env --project-name ishastra-airgap down
```

The image runs with `--network none`; the API health/readiness endpoints answer
locally after migration. On 2026-12-20 this stack was started from the unpacked
bundle with `--pull never`, a temporary `.env`, `SITE_ADDRESS=:80` and a signed
scope: `migrate` exited 0 (schema version 36), the API, gateway, PostgreSQL and
Redis were healthy, `/api/health` returned `version: 4.0.2`, and `/api/ready`
returned `ready: true` with `database`, `audit_chain` and `scope_configured`
all true. The test stack was removed with `docker compose down -v`. For a full
end-to-end check, run a signed-scope assessment against an included offline
target and verify the resulting bundle with `verify_evidence_standalone.py`.

## 6. What the bundle proves and does not prove

- Images, SBOM, internal checksums and tarball checksum are included.
- The SLSA provenance is an in-toto statement. A local run uses
  `local-unsigned-builder` and is **not** a certified SLSA level; official
  releases use the GitHub Actions attestation and Sigstore signing jobs.
- The SBOM lists Python packages in the app image venv and container image
  digests. It does not enumerate every OS package in the base images.
- PostgreSQL in this bundle is single-host. For the Patroni HA profile, see
  `deploy/ha/postgres-patroni/compose.yaml` (the HA data tier is a separate,
  experimental profile in this release).
