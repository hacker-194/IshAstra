# Release Process

IshAstra uses semantic versioning (`X.Y.Z`). The npm manifest version, runtime constant, container tag reference, changelog, and Git tag must match.

## Version Locations

- `package.json`: `"version"` (for example `"4.0.2"`)
- `server.js`: `APP_VERSION`
- `docker-compose.yml` & `examples/docker-compose.postgres.yml`: `ishastra:4.0.2`
- `CHANGELOG.md`: release heading & notes
- Git tag: `vX.Y.Z` (for example `v4.0.2`)

## Pre-Release Verification

```bash
npm run lint
npm run build
npm test
docker compose -f examples/docker-compose.postgres.yml config --quiet
```

## Automated GitHub Release Workflow (`.github/workflows/release.yml`)

Pushing a version tag matching `v*` triggers `.github/workflows/release.yml`, which:

1. Verifies the Git tag (`vX.Y.Z`) matches `"version"` in `package.json`.
2. Installs dependencies on Node.js 22 and runs `npm run lint`, `npm run build`, and `npm test`.
3. Generates a reproducible source tarball (`ishastra-vX.Y.Z.tar.gz`) and `SHA256SUMS`.
4. Publishes a GitHub Release with release notes from `CHANGELOG.md` and attached verification checksums.

## Tagging a Release

```bash
# Ensure CHANGELOG.md and package.json are updated and committed with DCO sign-off
git tag -s v4.0.2 -m "Release v4.0.2"
git push origin v4.0.2
```
