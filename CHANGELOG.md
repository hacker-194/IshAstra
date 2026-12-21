# Changelog

## Unreleased

### Added (2026-12-21)

- **PostgreSQL / Cloud SQL Persistence (`src/db/*`)**: Added Drizzle ORM + `pg.Pool` schema and persistence layer (`users`, `workspace_state`, `workspace_records`, `audit_entries`, `revoked_permit_ids`) configured via `SQL_HOST`, `SQL_DB_NAME`, `SQL_USER`, `SQL_PASSWORD`, with automatic in-memory fallback for unconfigured local previews.
- **Firebase Google Sign-In (`src/lib/firebase-admin.ts`, `public/auth.js`)**: Added server-side Firebase Admin ID-token verification, `/api/auth/client-config`, on-demand token retrieval (zero token storage in `localStorage`/`sessionStorage`), and Google Sign-In modal workflow in the SPA.
- **Trust Passport (`PASSPORT.*`)**: Vendor readiness scoring (0–100), HMAC-signed tokens, tamper-rejection verification, privacy-safe shareable badge (`/api/public/passport/:id`), SSRF-blocked live header probes, and print-ready certificate output.
- **6-Hour Emergency Roll-Call (`ATTEST.*`)**: Broadcast critical advisories with live SLA countdowns, collect signed vendor attestations, and export SHA-256 + HMAC-signed regulator dossiers linked to the audit chain.
- **Safe-Harbor Digital Testing Permits (`PERMIT.*`)**: Issue time-boxed, HMAC-signed researcher authorization tokens with instant kill-switch revocation persisted in PostgreSQL.
- **Compliance & Localization**: Bilingual English / नेपाली (`इशअस्त्र`) UI, Bikram Sambat dates, source-aligned NTA Cyber Security Byelaw 2077 (clauses 31, 49, 53–56), NRB CRG 2023 (§§141, 145–147, 155–156, 159), NCSP 2023, and 7 regional Asian frameworks with automated `20/20` accuracy verification (`GET /api/compliance/verify`).
- **Workspace Reset & Complete UI Actions**: Added `POST /api/workspace/reset` to atomically clear PostgreSQL/in-memory state and restore the clean sample ecosystem, fixed in-place organization editing (`PATCH /api/v2/orgs/:orgId`), and wired all interactive controls with clean accessible modals.

### Fixed (2026-12-21)

- Fixed `[DB] Hydration failed: Assignment to constant variable.` in `ensureDbHydrated()` by updating `activeScope` via `Object.assign()` instead of reassigning a `const` binding.
- Fixed monotonic `auditSeq` initialization during PostgreSQL audit chain hydration and eliminated an async DB clear/seed race condition in `POST /api/workspace/reset`.
- Imported `dotenv/config` at startup in `server.js` so `.env` files work out of the box on standalone and Docker deployments.
- Replaced legacy Python/Helm/MkDocs GitHub Actions workflows with Node.js 22 CI, CodeQL JavaScript/TypeScript analysis, Hadolint, Docker Compose validation, and Trivy security scanning.

### Changed (2026-12-21)

- Migrated container runtime and package scripts to Node.js 22 (`tsx server.js`) and `node:22-alpine` non-root `Dockerfile`.
- Hardened `server.js` with `Permissions-Policy`, `Cross-Origin-Opener-Policy`, sanitized `X-Request-ID`, `Cache-Control: no-store` on API routes, static asset caching (`ETag`, `max-age=3600`), clean stack-free JSON errors, and graceful `SIGTERM`/`SIGINT` shutdown.
- Updated root documentation (`README.md`, `CLAIMS.md`, `ARCHITECTURE.md`, `DEPLOYMENT.md`, `SECURITY.md`, `CONTRIBUTING.md`, `ROADMAP.md`, `SUPPORT.md`, `GOVERNANCE.md`, `THIRD_PARTY_NOTICES.md`, `CODEOWNERS`) and primary `docs/` pages to accurately describe the active Node.js 22 + PostgreSQL + Firebase runtime.

## 4.0.2 - 2026-12-18

- Initial public `4.0.2` beta baseline: authorization-first Scope Gate, signed evidence bundles, hash-chained audit trail, RBAC organizations, and baseline compliance crosswalks.
