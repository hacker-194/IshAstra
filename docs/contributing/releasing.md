# Release Process

IshAstra uses semantic versioning. The package version, Helm chart version, and Git tag must match.

## Version locations

- `pyproject.toml`: `[project].version`
- `deploy/helm/ishastra/Chart.yaml`: `version` and `appVersion`
- Git tag: `vX.Y.Z` (for example `v4.0.2`)

## Pre-release checks

```bash
make readiness
mkdocs build --strict
python -m build
```

Run `make readiness` with `ISHASTRA_TEST_PG_DSN` set to include PostgreSQL tests.

## Release workflow

Pushing a version tag starts `.github/workflows/release.yml`. The workflow:

1. Checks that the tag matches `pyproject.toml`.
2. Installs pinned dependencies and runs `pytest -q`.
3. Builds the sdist and wheel.
4. Installs the wheel in a clean virtual environment and checks `ishastra --version` and the proof version.
5. Generates an SPDX SBOM with `scripts/generate_sbom.py`.
6. Writes `SHA256SUMS` and signs it with Sigstore cosign.
7. Creates build provenance attestation and uploads the artifacts.
8. Creates or updates the GitHub release.
9. Publishes the wheel and sdist to PyPI through trusted publishing when the
   repository variable `PYPI_PUBLISH` is set to `true`.

PyPI publishing needs a one-time trusted publisher setup at PyPI for repository
`hacker-194/IshAstra`, workflow `release.yml`, and environment `pypi`. After
that setup, set the repository variable `PYPI_PUBLISH=true`.

## Creating a release

```bash
git tag v4.0.2
git push origin v4.0.2
```
