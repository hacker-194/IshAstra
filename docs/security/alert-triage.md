# Security Alert & CI Gate Triage

**Snapshot:** 2026-12-21 (`v4.0.2`, Node.js 22 / Express 5 / PostgreSQL).

Security scanning and static analysis for IshAstra are automated across `.github/workflows/`:

| Pipeline | Scope | What It Verifies |
|---|---|---|
| `ci.yml` | Source, Hygiene, `node:test`, Live API | Runs `npm run lint`, `npm run build`, `npm test`, tracked-secret check, zero forbidden dialogs/brand leaks, and full end-to-end API smoke suite |
| `codeql.yml` | JavaScript / TypeScript | Static SAST checks across `server.js`, `lib/`, `src/`, and `public/` |
| `security-scan.yml` | Supply Chain & Containers | `npm audit --omit=dev --audit-level=high`, TruffleHog secret verification, production license allowlist, Hadolint, `docker compose config` |
| `docker-security.yml` | Container Image | Builds non-root `node:22-alpine` container and runs Trivy OS/dependency vulnerability scan |

## Triage Workflow

1. Confirm alerts are reproducible against `main` (`npm test` / `npm audit`).
2. Patch runtime issues in code and add a regression assertion under `tests/*.test.js`.
3. Document any justified false positives or temporary container exceptions cleanly inside `.trivyignore.yaml` with review dates.
4. See [SECURITY.md](../../SECURITY.md) for vulnerability disclosure timelines and the planned external penetration test prior to enterprise GA.
