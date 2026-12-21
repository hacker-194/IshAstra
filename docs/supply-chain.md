# Supply Chain & Release Hygiene

**Last updated:** 2026-12-21

This page documents how IshAstra builds, verifies, and packages its Node.js 22 application and container artifacts.

## Versioning

Version `4.0.2` is tracked consistently across:
- `package.json` (`"version": "4.0.2"`)
- `server.js` (`APP_VERSION = '4.0.2'`)
- `docker-compose.yml` (`image: ishastra:4.0.2`)
- `CHANGELOG.md` and `CLAIMS.md`

## Automated Verification Pipelines (`.github/workflows/`)

1. **`ci.yml`**: Refuses committed `.env`, `.db`, `.sqlite`, and `.pem`/`.key` files; runs `npm run lint` and `npm run build`; checks brand & dialog hygiene; boots `tsx server.js` and runs the end-to-end API smoke suite.
2. **`security-scan.yml`**: Runs `npm audit --omit=dev --audit-level=high`, TruffleHog verified secret scan, permissive license check across production `node_modules`, Hadolint on `Dockerfile`, and `docker compose config --quiet`.
3. **`docker-security.yml`**: Builds the non-root `node:22-alpine` image (`Dockerfile`), scans OS and Node.js packages with Trivy (respecting documented exceptions in `.trivyignore.yaml`), and uploads SARIF results.
4. **`codeql.yml`**: Runs GitHub CodeQL analysis for `javascript-typescript`.
5. **`dco.yml`**: Enforces `Signed-off-by` DCO commit sign-off on pull requests.
6. **`docs.yml`**: Verifies core root documentation files exist and remain free of legacy branding or outdated regulatory citations.

## Limits

- IshAstra is not yet published as a standalone package on `npm`; deploy directly from source or via the `Dockerfile` build.
- No third-party external supply-chain audit or SLSA Level 3 attestation has been issued yet.
