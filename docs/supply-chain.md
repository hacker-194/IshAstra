# Supply chain and release

This page records what is verified about how IshAstra is built, signed, and
published, and what remains unverified.

## Versions

| Source | Value |
| --- | --- |
| `pyproject.toml` | `4.0.2` |
| Built wheel/sdist | `ishastra-4.0.2-py3-none-any.whl`, `ishastra-4.0.2.tar.gz` |
| Installed clean venv | `ishastra.__version__ == "4.0.2"` |

`ishastra.__version__` reads installed distribution metadata rather than a
hard-coded string, so it cannot drift from the built artifact.

## Release pipeline

`.github/workflows/release.yml` runs on a `v*` tag:

1. Check the tag matches the package version.
2. Run the full test suite on the tagged commit.
3. Build sdist and wheel.
4. Install the wheel in a clean venv and run `ishastra --version`.
5. Generate the SPDX SBOM and `SHA256SUMS`.
6. Sign `SHA256SUMS` with `cosign sign-blob` (keyless, OIDC).
7. Build the runtime image and run `scripts/build_airgap_bundle.py` to add an
offline air-gap tarball, offline Compose file, SPDX SBOM, sidecar checksum and
in-toto provenance to `dist`.
8. Generate `SHA256SUMS` over `dist/*`, sign it keyless with `cosign sign-blob`,
and emit build-provenance attestations for `dist/*` with
`actions/attest-build-provenance`.
9. Upload `dist` and publish the GitHub release.

Release workflow run [50207032159](https://github.com/hacker-194/IshAstra/actions/runs/50207032159)
passed for `v4.0.2` on 2026-12-18. The release page contains the wheel, sdist,
SBOM, `SHA256SUMS`, and `SHA256SUMS.sigstore.json`.

The separate `publish-pypi` job uses trusted publishing (no stored API token):
`id-token: write`, environment `pypi`, and `skip-existing: true`. It is gated by
the repository variable `PYPI_PUBLISH == 'true'` because the PyPI project and
trusted publisher are not configured yet. `ishastra` has not been published to
PyPI.

## Air-gap bundle

`scripts/build_airgap_bundle.py` saves the app, PostgreSQL, Redis and Caddy
images, generates an offline Compose file with `pull_policy: never`, writes an
SPDX SBOM (app-image venv packages plus image digests), internal `SHA256SUMS`,
a `.sha256` checksum for the tarball, and optional Ed25519 signature/JWKS plus
an in-toto provenance statement. Local verification on 2026-12-20 rebuilt
`ishastra:4.0.2` from the tree and built the bundle (388 MiB, 72 SBOM packages,
signed with a temporary test key): the tarball and sidecar signature verified,
unpacked `SHA256SUMS` verified, the generated Compose rendered 7 services with
`pull_policy: never`, and `docker run --network none ... --version` returned
`ishastra 4.0.2`. The unpacked stack was also started with `--pull never`, a
temporary `.env` and a signed scope: `migrate` exited 0 (schema 36), services
were healthy, and `/api/ready` reported database, audit chain and scope ready.
The bundle includes `.env.example` and the PostgreSQL initdb scripts. The release workflow builds the bundle from the tagged tree, but no
tagged release has yet published one. The SBOM does not enumerate every OS
package in the base images, and the local provenance builder id is not a
certified SLSA level. See [air-gap install](runbooks/airgap-install.md).

## Reproducible build note

A local check on the 4.0.0 tree with Python 3.14 found the wheel was
byte-identical across two `SOURCE_DATE_EPOCH` builds, while the sdist was
content-identical but not byte-identical because gzip stores a timestamp. This
check was not repeated for 4.0.2 and does not prove cross-interpreter identity.
The release publishes `SHA256SUMS` over the exact artifacts it signed; that file
is the verification anchor.

## SBOM

```bash
python scripts/generate_sbom.py --output dist/ishastra.spdx.json
```

Produces SPDX-2.3 JSON from the installed environment. It describes what was
installed, not a hermetic rebuild recipe.

## Workflow permissions and pinning

- Every `uses:` action is pinned to a commit SHA with a version comment.
- Both Docker stages are pinned to a `python:3.12-slim` manifest digest.
- `constraints.txt` pins direct dependencies to exact versions.
- Scorecard `PinnedDependenciesID` flags unpinned `pip install` commands and
  image pulls in workflows. These 40 findings were reviewed and dismissed as
  accepted CI-tooling risk on 2026-12-18.
- Repository alerts snapshot (2026-12-19): 325 open code-scanning alerts
  (after re-analysis of `main`), 2 open secret-scanning alerts for AWS fixture
  IDs in tests, and Dependabot vulnerability alerts disabled (API 403).
  Dependabot version-update PRs are configured. See
  [alert triage](security/alert-triage.md).

## Container CVE

The runtime image bundles pinned scanner versions, including `nuclei` v3.11.1.
Upstream release status is not claimed here; the pinned version is what the
image build uses. Go dependency CVEs compiled into the `nuclei` binary are
accepted in `.trivyignore.yaml` until 2027-05-01. They are listed in
[alert triage](security/alert-triage.md).

## Limits

- No third-party security audit has reviewed the build or runtime images.
- The release artifacts are signed and reproducible-build evidence is limited to
  the 4.0.0 local note above; 4.0.2 byte-level reproducibility is not proven.
- PyPI publication is configured but not enabled.
- No multi-architecture image build is tested on a non-Linux host.
