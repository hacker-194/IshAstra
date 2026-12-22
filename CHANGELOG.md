# Changelog

## Unreleased

### Security & Honesty Fixes (2026-12-22)

- Added production startup guard (`lib/config.js`): in `NODE_ENV=production`, the server refuses to start when required secrets are missing, shorter than 16 characters, still placeholders, or when SQL variables are empty.
- Added `scripts/preflight.mjs` and `npm run preflight`: checks Node version, secrets, SQL variables, `firebase-config.json`, scope file, PostgreSQL connectivity and the 5 tables, and optionally `/api/health` and `/api/ready` via `ISHASTRA_BASE_URL`.
- Added `SQL_PORT` and `SQL_SSL` support to the PostgreSQL pool and Drizzle config. Removed demo secret defaults from `examples/docker-compose.postgres.yml`.
- Added `tests/config.test.js` for config validation and fail-fast production startup. Verified a real PostgreSQL 16 pilot flow with Docker: schema push, production start, scope/assessment/asset/audit writes, restart persistence, and preflight pass.
- Implemented live scope-gated checks in `lib/scanner.js`: exposure paths (`.git`, `.env`, `.svn`, backups), same-origin crawl (links, directory listing, server banner), OpenAPI/Swagger discovery and security-scheme review, and TCP connect/banner on the allowed port. All HTTP checks use `runSafeHttpGet` with public-host validation and pinned DNS.
- Added runners for installed scanner binaries (`nmap`, `nuclei`, `nikto`, `sqlmap`) with fixed arguments, profile time budgets, no shell, and output parsing into findings. External scanners are enabled by default when installed and can be disabled with `ISHASTRA_EXTERNAL_SCANNERS=0`; `/api/adapters` reports per-host availability.
- Added `tests/scanner.test.js` with mocked live targets; `lib/ssrf_guard.js` now exports bounded `runSafeHttpGet`.
- Authorization scopes are now per workspace (`scopes` collection); `GET/POST /api/scope`, `POST /api/scope/check`, assessments, permits, PTaaS defaults, and evidence bundle `scope.json` use the caller workspace scope. The admin workspace keeps `active_scope`; a workspace can no longer affect another workspace's scope.
- Enforced plan-tier entitlements from `COMMERCIAL_PLANS`: compliance pack export, roll-calls, permits, and integrations need `standard`+; PTaaS review queue needs `pro`+; white-label partners need `enterprise`+; assessment creation enforces `max_targets` per tier with HTTP `402`. Added `getEntitlementsForTier()` in `lib/licensing.js`.
- Enforced workspace isolation across assessments, findings, assets, policies, Trust Passports, roll-calls, permits, evidence bundles, PTaaS reviews, API keys, orders, organizations, and audit reads. Global scope, platform settings, tenant creation, integrations, partners, license keys, and workspace reset now require the admin workspace. Org routes enforce membership plus minimum roles (`team_lead` / `org_admin`) and role-assignment limits.
- Issued API keys are now stored as SHA-256 hashes; raw secrets are returned only at creation and omitted from listings. Legacy plaintext keys are migrated on first successful use.
- Firebase Google Sign-In no longer maps every verified user to the admin workspace: admin requires `ISHASTRA_ADMIN_EMAILS` or a workspace owner-email match; other users get a personal non-admin workspace (optional `ISHASTRA_ALLOWED_EMAILS` / `ISHASTRA_ALLOWED_DOMAINS` allowlist).
- MFA state is now stored per workspace (`mfa_states`) instead of one global state; legacy `mfa_state` is hydrated for the admin workspace only.
- Assessment adapters no longer fabricate `ok` results or random elapsed times: only `ishastra-http` performs a live check, all others report `unavailable` / `not_run` with zero elapsed time, and affected jobs are marked `partial`.
- Header probes now connect to the already-validated DNS IP with a pinned lookup (prevents DNS rebinding).
- Trust Passports now state `attestation_basis: self_reported_controls`; docs clarify that the `20/20` compliance verifier checks the registry/citations, not legal compliance.
- Added `tests/tenant_isolation.test.js` covering cross-workspace access, API key hashing/list scoping, and admin-only routes.

### Cleanup (2026-12-22)

- Removed leftover AI Studio artifacts (`public/assets/aistudio/`, `metadata.json`, unused `deploy/` stubs) and renamed `firebase-applet-config.json` to `firebase-config.json`.
- Replaced `bun.lock` with an npm `package-lock.json`, added license/repository metadata to `package.json`, and removed the broken `[TEMPLATE]` header from environment templates.
- Rewrote stale deployment, runbook, API, use-case, and compliance docs that referenced the previous Python CLI, worker/Redis queue, SQLite, Helm, and JWKS workflows. Removed obsolete TLA+ and worker docs.
- Removed non-functional feature-flag toggles from the Settings UI and cleared obsolete Trivy ignore entries.

### Added (2026-12-21)

- **PostgreSQL / Cloud SQL Persistence (`src/db/*`)**: Added Drizzle ORM + `pg.Pool` schema and persistence layer (`users`, `workspace_state`, `workspace_records`, `audit_entries`, `revoked_permit_ids`) configured via `SQL_HOST`, `SQL_DB_NAME`, `SQL_USER`, `SQL_PASSWORD`, with automatic in-memory fallback for unconfigured local previews.
- **Firebase Google Sign-In (`src/lib/firebase-admin.ts`, `public/auth.js`)**: Added server-side Firebase Admin ID-token verification, `/api/auth/client-config`, on-demand token retrieval (zero token storage in `localStorage`/`sessionStorage`), and Google Sign-In modal workflow in the SPA.
- **Trust Passport (`PASSPORT.*`)**: Vendor readiness scoring (0–100), HMAC-signed tokens, tamper-rejection verification, privacy-safe shareable badge (`/api/public/passport/:id`), SSRF-blocked live header probes, and print-ready certificate output.
- **6-Hour Emergency Roll-Call (`ATTEST.*`)**: Broadcast critical advisories with live SLA countdowns, collect signed vendor attestations, and export SHA-256 + HMAC-signed regulator dossiers linked to the audit chain.
- **Safe-Harbor Digital Testing Permits (`PERMIT.*`)**: Issue time-boxed, HMAC-signed researcher authorization tokens with instant kill-switch revocation persisted in PostgreSQL.
- **Compliance & Localization**: Bilingual English / नेपाली (`इशअस्त्र`) UI, Bikram Sambat dates, source-aligned NTA Cyber Security Byelaw 2077 (clauses 31, 49, 53–56), NRB CRG 2023 (§§141, 145–147, 155–156, 159), NCSP 2023, and 7 regional Asian frameworks with automated `20/20` accuracy verification (`GET /api/compliance/verify`).
- **Workspace Reset & Complete UI Actions**: Added `POST /api/workspace/reset` to atomically clear PostgreSQL/in-memory state and restore the clean sample ecosystem, fixed in-place organization editing (`PATCH /api/v2/orgs/:orgId`), and wired all interactive controls with clean accessible modals.

- **Modular Core Libraries (`lib/adapters.js`, `lib/permissions.js`)**: Extracted assessment profile/SARIF/CI builders and RBAC/plan-tier/tenant-access checks from `server.js` into testable pure modules.
- **Unit & HTTP Integration Test Suites (`tests/*.test.js`)**: Added `node:test` coverage across Scope Gate normalization & exclusions, adapter availability & SARIF/CI summary generation, RBAC privilege-escalation prevention, RFC 6238 TOTP MFA recovery burn, offline license verification, SIEM formatting, and live Express HTTP integration flows (`npm test`).
- **SIEM Audit Log Export (`GET /api/audit/export`, `lib/audit_chain.js`)**: Added NDJSON and CEF telemetry export endpoints and an **Export SIEM (NDJSON)** button in the Audit Log UI.
- **Runnable Examples & Two-Service Compose (`examples/`)**: Added annotated scope documents (`staging-web`, `nepal-bfsi`), assessment profiles, a standalone PostgreSQL + IshAstra Docker Compose file (`examples/docker-compose.postgres.yml`), and an end-to-end walkthrough (`npm run demo`).
- **Tagged Release Automation (`.github/workflows/release.yml`)**: Added tag-triggered (`v*`) GitHub Release workflow validating `package.json` version alignment, lint/build/tests, source archive packaging, and `SHA256SUMS`.

### Fixed (2026-12-21)

- Fixed `[DB] Hydration failed: Assignment to constant variable.` in `ensureDbHydrated()` by updating `activeScope` via `Object.assign()` instead of reassigning a `const` binding.
- Fixed monotonic `auditSeq` initialization during PostgreSQL audit chain hydration and eliminated an async DB clear/seed race condition in `POST /api/workspace/reset`.
- Imported `dotenv/config` at startup in `server.js` so `.env` files work out of the box on standalone and Docker deployments.
- Replaced legacy Python/Helm/MkDocs GitHub Actions workflows and templates (`dependabot.yml`, `PULL_REQUEST_TEMPLATE.md`, `GOOD_FIRST_ISSUES.md`) with Node.js 22 CI, CodeQL JavaScript/TypeScript analysis, Hadolint, Docker Compose validation, and Trivy security scanning.
- Fixed `[hidden]` collapse rules and desktop/mobile header layout polish across English and नेपाली (`इशअस्त्र`) themes.

### Changed (2026-12-21)

- Migrated container runtime and package scripts to Node.js 22 (`tsx server.js`) and `node:22-alpine` non-root `Dockerfile`.
- Hardened `server.js` with `Permissions-Policy`, `Cross-Origin-Opener-Policy`, sanitized `X-Request-ID`, `Cache-Control: no-store` on API routes, static asset caching (`ETag`, `max-age=3600`), clean stack-free JSON errors, `tenant_id` scoping on admin-minted API keys, and graceful `SIGTERM`/`SIGINT` shutdown.
- Updated root documentation (`README.md`, `CLAIMS.md`, `ARCHITECTURE.md`, `DEPLOYMENT.md`, `SECURITY.md`, `CONTRIBUTING.md`, `ROADMAP.md`, `SUPPORT.md`, `GOVERNANCE.md`, `THIRD_PARTY_NOTICES.md`, `CODEOWNERS`) and `docs/` pages to describe a single Node.js 22 + PostgreSQL + Firebase workflow with zero conflicting Python setup instructions.

## 4.0.2 - 2026-12-18

- Initial public `4.0.2` beta baseline: authorization-first Scope Gate, signed evidence bundles, hash-chained audit trail, RBAC organizations, and baseline compliance crosswalks.
