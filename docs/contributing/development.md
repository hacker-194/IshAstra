# Development Guide

This guide covers local setup, common commands, and the repository layout for contributors working on the **Node.js 22** codebase.

## Prerequisites

- **Node.js 22** (or 20+) and `npm`
- **Git**
- **PostgreSQL 15+** or Google Cloud SQL (optional — local preview mode runs in memory when `SQL_*` vars are unset)
- **Docker and Docker Compose** (optional — see `examples/docker-compose.postgres.yml` or root `docker-compose.yml`)

## Local Setup

```bash
cp .env.example .env
npm install
npm run lint
npm test
npm run dev
```

Open `http://127.0.0.1:3000`. Leave `SQL_*` and `ISHASTRA_API_KEY` empty in `.env` for zero-database local preview mode, or populate PostgreSQL credentials and push the schema:

```bash
npx drizzle-kit push --config=src/db/drizzle.config.ts --force
npm run dev
```

## Common Commands

| Task | Command |
|---|---|
| Start dev server (`tsx`) | `npm run dev` |
| Start production server | `npm start` |
| Run unit & API integration tests | `npm test` |
| Check JS/TS syntax & types | `npm run lint` |
| Run full build validation | `npm run build` |
| Run quickstart API walkthrough | `npm run demo` |
| Push Drizzle PostgreSQL schema | `npx drizzle-kit push --config=src/db/drizzle.config.ts --force` |

## Repository Layout

- `server.js` — Express 5 API server, authentication/MFA guards, Scope Gate enforcement, signed evidence & dossiers
- `lib/` — Pure Node.js domain modules:
  - `scope_gate.js` — Default-deny URL/hostname/wildcard/port Scope Gate and file loader
  - `ssrf_guard.js` — Public HTTP(S) URL validator, private IP/metadata IP blocker, DNS-pinning probe
  - `adapters.js` — Assessment profiles, adapter availability evaluator, SARIF 2.1.0 & CI summary builders
  - `permissions.js` — Organization RBAC hierarchy, anti-escalation role rules, plan tiers, tenant isolation
  - `audit_chain.js` — Canonical JSON hash-chained audit ledger + SIEM NDJSON/CEF export formatters
  - `compliance.js` — NTA Byelaw 2077, NRB CRG 2023, NCSP 2023, 7 Asian frameworks, `20/20` verifier
  - `mfa.js` — RFC 6238 TOTP MFA & `scrypt` recovery codes
  - `licensing.js`, `trust_network.js`, `rate_limit.js` — Commercial licensing, Trust Passports, Roll-Calls, Permits, sliding-window rate limits
- `src/db/` — Drizzle ORM schema (`schema.ts`), lazy `pg.Pool` (`index.ts`), and parameterized query store (`store.ts`)
- `src/lib/firebase-admin.ts` — Firebase Admin SDK ID-token verification
- `public/` — Bilingual EN / नेपाली (`इशअस्त्र`) SPA (`index.html`, `app.js`, `auth.js`, `styles.css`, `design-tokens.css`)
- `examples/` — Annotated scopes, profiles, two-service PostgreSQL Compose file, and `quickstart-demo.mjs`
- `tests/` — `node:test` unit and live HTTP integration suites (`ha_core.test.js`, `scope_gate.test.js`, `adapters.test.js`, `permissions_security.test.js`, `api_integration.test.js`)
- `.github/` — CI, CodeQL, Trivy, Release (`release.yml`), Dependabot, and contributor starter tasks (`GOOD_FIRST_ISSUES.md`)

## Workflow

1. Create a topic branch from `main`.
2. Make focused changes and add tests in `tests/` for any new logic or bug fix.
3. Run `npm run lint`, `npm run build`, and `npm test`.
4. Commit with `git commit -s` (DCO sign-off required by CI) and open a pull request.
