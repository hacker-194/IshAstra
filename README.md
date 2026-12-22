<div align="center">

<img src="./assets/banner.svg" alt="IshAstra — Authorization-First Security Assessment Platform" width="100%">

<br>

### Default-deny Scope Gate, PostgreSQL persistence, cryptographic audit trails, and Nepal & Asia compliance readiness.

**Beta release 4.0.2.** Ready for supervised pilots and production-backed single-host deployments with PostgreSQL.
⚠ **No third-party security audit or SOC 2 / ISO 27001 / PCI DSS certificate yet.** Review [CLAIMS.md](CLAIMS.md) before regulated production rollout. ⚠

<br>

[![License](https://img.shields.io/github/license/hacker-194/IshAstra?style=for-the-badge&color=2563eb)](LICENSE)
[![Node.js](https://img.shields.io/badge/node.js-22-339933?style=for-the-badge&logo=node.js&logoColor=white)](https://nodejs.org)
[![Express](https://img.shields.io/badge/express-5-000000?style=for-the-badge&logo=express&logoColor=white)](https://expressjs.com)
[![PostgreSQL](https://img.shields.io/badge/postgresql-drizzle%20orm-4169e1?style=for-the-badge&logo=postgresql&logoColor=white)](https://www.postgresql.org)
[![Status](https://img.shields.io/badge/status-4.0.2%20beta-f59e0b?style=flat-square)](CLAIMS.md)

<p>
  <a href="#quick-start"><b>Quick start</b></a> &nbsp;·&nbsp;
  <a href="#architecture"><b>Architecture</b></a> &nbsp;·&nbsp;
  <a href="#documentation"><b>Docs</b></a> &nbsp;·&nbsp;
  <a href="#security"><b>Security</b></a> &nbsp;·&nbsp;
  <a href="#contributing"><b>Contributing</b></a>
</p>

</div>

## Status

IshAstra `4.0.2` (beta) is an authorization-first security assessment, audit-evidence, and supply-chain Trust Passport platform built on **Node.js 22 / Express 5**, **PostgreSQL (Cloud SQL + Drizzle ORM)**, and **Firebase Google Sign-In + API Key authentication**, with a bilingual **English / नेपाली (`इशअस्त्र`)** interface.

It is **not** independently audited or certified (no SOC 2, ISO 27001, or PCI DSS attestation yet). See [CLAIMS.md](CLAIMS.md) for what IshAstra proves technically vs. what still requires external legal, merchant, or auditor sign-off.

### Core Capabilities

- **Default-Deny Scope Gate (`server.js`, `lib/scope_gate.js`, `scope.example.json`)**: Every assessment request is validated against explicit include/exclude hosts, wildcard patterns, and `allowed_ports` before execution; out-of-scope requests return HTTP `403` and log a hash-chained `scope_gate_denied` entry.
- **Persistent PostgreSQL Backend (`src/db/*`)**: Stores users, workspace state, tenant records (assessments, findings, Trust Passports, roll-calls, permits, organizations, teams, orders, licenses), tamper-evident audit chains, and revoked permit IDs via Drizzle ORM. Automatically falls back to clean in-memory preview storage if `SQL_*` variables are unset.
- **Authentication, Tenant Isolation & RFC 6238 TOTP MFA (`src/lib/firebase-admin.ts`, `public/auth.js`, `lib/mfa.js`)**: Supports Firebase Google Sign-In ID tokens, Bearer API keys (`ISHASTRA_API_KEY` or issued workspace keys stored as SHA-256 hashes), per-workspace TOTP 2FA with `scrypt`-hashed recovery codes, and workspace-scoped records with admin-only platform routes. Unknown Firebase users get a personal non-admin workspace; admin access requires `ISHASTRA_ADMIN_EMAILS` or a workspace owner-email match.
- **SIEM Audit Streaming (`lib/audit_chain.js`, `GET /api/audit/export`)**: Hash-chained audit log (`prev_hash` → `chain_hash`) exportable directly as NDJSON or CEF for Splunk, Elastic, QRadar, or Wazuh ingestion alongside tamper verification (`GET /api/audit/verify`).
- **Compliance & Audit Evidence Packs (`lib/compliance.js`)**: Source-aligned mappings for **NTA Cyber Security Byelaw 2077 (clauses 31, 49, 53–56)**, **NRB CRG 2023 (§§141, 145–147, 155–156, 159)**, **NCSP 2023 (2080 BS)**, and **7 regional Asian frameworks** (MAS TRM, BNM RMiT, OJK/SEOJK 29/2022, BSP M-2024-029, BOT SorKorChor 5/2566, India RBI/CERT-In/SEBI CSCRF/DPDP, Vietnam Law 116/2025 & Decree 332/2026), with Bikram Sambat dates and an automated `20/20` accuracy verifier (`GET /api/compliance/verify`).
- **Trust Passport (`PASSPORT.*`) & 6-Hour Emergency Roll-Call (`ATTEST.*`) (`lib/trust_network.js`)**: Shareable signed vendor readiness cards (0–100 due-care score computed from **self-reported** control signals), privacy-safe public badges (`/api/public/passport/:id`), SSRF-protected live HTTP security header probes, emergency CVE roll-call coordination, and signed SHA-256 + HMAC regulator dossier exports.
- **Safe-Harbor Digital Testing Permits (`PERMIT.*`)**: Time-boxed, HMAC-signed researcher authorization tokens with instant kill-switch revocation persisted in PostgreSQL.
- **PTaaS Validation, White-Label Partners & Commercial Tiers (`lib/licensing.js`)**: Human reviewer validation queue with retest credits, white-label partner portal, offline HMAC license keys, and Nepal/Asia tier records (`NPR` / `USD`).

## Quick start (Node.js 22)

### 1. Configure & install

Requires **Node.js 22+** (single unified JavaScript/TypeScript runtime — no Python virtualenv needed).

```bash
cp .env.example .env
npm install
```

Set strong random secrets in `.env` for production (`ISHASTRA_API_KEY`, `ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_BUNDLE_SECRET`, `ISHASTRA_LICENSE_SECRET`, `ISHASTRA_PASSPORT_SECRET`).

To enable persistent PostgreSQL / Cloud SQL storage, set `SQL_HOST`, `SQL_DB_NAME`, `SQL_USER`, `SQL_PASSWORD`, `SQL_ADMIN_USER`, and `SQL_ADMIN_PASSWORD` in `.env` and push the schema:

```bash
npx drizzle-kit push --config=src/db/drizzle.config.ts --force
```

> **Preview Fallback**: If `SQL_*` database variables and `ISHASTRA_API_KEY` are left blank, the server runs in single-user local preview mode with in-memory storage and clearly marks seeded demo Trust Passport and roll-call entries as **Sample**.

### 2. Verify, start & run the example walkthrough

```bash
npm run lint
npm run build
npm test
npm run preflight
npm start
```

`npm run preflight` checks production secrets, SQL variables, PostgreSQL tables, the Firebase config, and the scope file. Use `npm run preflight -- --allow-insecure` only for local in-memory preview.

Open `http://localhost:3000` (use `npm run dev` during active local development). In another terminal, run the annotated API walkthrough:

```bash
npm run demo
```

See [examples/](examples/README.md) for annotated scope JSON files (`staging-web`, `nepal-bfsi`), assessment profiles, and a self-contained two-service PostgreSQL + IshAstra Docker Compose stack (`examples/docker-compose.postgres.yml`).

### Docker

```bash
docker build -t ishastra:4.0.2 .
docker run -p 3000:3000 --env-file .env ishastra:4.0.2
```

Or validate and run the two-service PostgreSQL + IshAstra stack:

```bash
docker compose -f examples/docker-compose.postgres.yml up -d --build
curl -fsS http://localhost:3000/api/health
```

## Architecture

```mermaid
flowchart TB
    UI["Bilingual SPA (public/)<br/>EN / नेपाली (इशअस्त्र)<br/>Firebase Google Sign-In"] --> API["Express 5 REST API (server.js)<br/>Port 3000 · Security Headers · MFA"]
    CLI["Bearer API Keys / CI"] --> API

    API --> AUTH["Auth & Tenant Guard<br/>Firebase Admin SDK · API Keys · TOTP MFA"]
    AUTH --> GATE["Default-Deny Scope Gate<br/>Include/Exclude · Wildcards · Ports"]
    GATE --> MOD["Domain Modules (lib/)<br/>Adapters · Permissions · Compliance · Licensing · Trust"]
    API --> SSRF["SSRF Guard<br/>Public HTTP(S) Only · DNS/Private IP Block"]

    MOD --> DB["Drizzle ORM (src/db/)<br/>PostgreSQL / Cloud SQL<br/>(or In-Memory Preview Fallback)"]
    GATE --> AUD["Hash-Chained Audit Log<br/>HMAC-SHA256 · SIEM NDJSON/CEF Export"]
```

### Key Repository Files

| Path | Role |
|---|---|
| `server.js` | Express 5 REST API, Scope Gate enforcement, auth/MFA middleware, signed evidence & dossiers |
| `lib/scope_gate.js`, `lib/ssrf_guard.js` | Normalized host/wildcard/port Scope Gate and DNS-pinning SSRF guard |
| `lib/adapters.js`, `lib/permissions.js` | Assessment profiles, SARIF 2.1.0 & CI summary builders, and RBAC/plan tier hierarchy helpers |
| `lib/compliance.js` | Nepal (NTA Byelaw 2077, NRB CRG 2023, NCSP 2023) & 7 Asian frameworks + `20/20` verifier |
| `lib/mfa.js`, `lib/rate_limit.js` | RFC 6238 TOTP MFA, `scrypt` recovery codes, and sliding-window rate limiter |
| `lib/audit_chain.js` | Canonical JSON hash-chained audit trail + SIEM NDJSON/CEF formatters |
| `lib/licensing.js`, `lib/trust_network.js` | Commercial NPR/USD plans, offline HMAC licenses, Trust Passports (`PASSPORT.*`), Roll-Calls (`ATTEST.*`), Permits (`PERMIT.*`) |
| `src/db/schema.ts`, `src/db/store.ts` | Drizzle PostgreSQL schema & parameterized persistence helpers |
| `src/lib/firebase-admin.ts` | Firebase Admin token verification & client configuration loader |
| `public/index.html`, `public/app.js`, `public/auth.js` | Bilingual Swiss-security SPA and popup Google Sign-In client |
| `examples/`, `tests/` | Annotated scopes, profiles, PostgreSQL Compose demo, `npm run demo`, and `node --test` suites |

## Verification & Quality Gates

CI (`.github/workflows/`) validates:

- **Lint, Build & Test Suite (`ci.yml`)**: `npm run lint`, `npm run build`, `npm test` (`tests/ha_core.test.js`, `tests/scope_gate.test.js`, `tests/adapters.test.js`, `tests/permissions_security.test.js`, `tests/api_integration.test.js`), tracked-secret refusal, zero legacy brand leaks or disallowed browser dialogs.
- **End-to-End API Smoke Suite (`ci.yml`)**: Boots `tsx server.js` and verifies security headers, sanitized `X-Request-ID`, clean JSON `400` errors, `20/20` compliance checks, Trust Passport issue/privacy/tamper-rejection, SSRF metadata IP blocking (`169.254.169.254`), emergency roll-call dossier signing, Safe-Harbor Permit kill-switch revocation, workspace reset, and audit chain verification.
- **Container, Release & Security Scans (`security-scan.yml`, `docker-security.yml`, `codeql.yml`, `release.yml`)**: CodeQL JavaScript/TypeScript analysis, `npm audit`, TruffleHog secret scan, dependency license checks, Hadolint, `docker compose config`, Trivy container scanning, and tagged `v*` GitHub Release packaging with `SHA256SUMS`.

## Documentation

| Guide | Description |
|---|---|
| [Claims & Verification](CLAIMS.md) | What IshAstra proves vs. external certifications & merchant steps |
| [Examples & Quickstart Demo](examples/README.md) | Sample scopes, assessment profiles, Compose stack, and `npm run demo` |
| [Architecture](ARCHITECTURE.md) | Active Node.js 22 / Express 5 / PostgreSQL / Firebase architecture |
| [Deployment Guide](DEPLOYMENT.md) | Environment setup, Drizzle PostgreSQL push, Docker, backups, and go-live checks |
| [Security Policy](SECURITY.md) | Vulnerability disclosure, audit & bounty status, controls, and operator checklist |
| [Contributing & Good First Issues](CONTRIBUTING.md) | Local dev workflow, tests, DCO sign-off, and [.github/GOOD_FIRST_ISSUES.md](.github/GOOD_FIRST_ISSUES.md) |
| [Governance](GOVERNANCE.md) | Project decision-making, maintainer path, and release process |
| [Roadmap](ROADMAP.md) | Delivered v4.0.2 milestones and upcoming 2027 goals |
| [Docs Index](docs/index.md) | Extended platform and compliance guides |

## Limitations

Full disclosures live in [CLAIMS.md](CLAIMS.md):

- **No third-party security audit or certification**: No SOC 2 Type II, ISO/IEC 27001, or PCI DSS attestation exists yet. External penetration testing is planned before enterprise GA.
- **Compliance outputs are mappings, not regulatory sign-off**: Automated checks (`GET /api/compliance/verify`, `20/20`) verify control alignment and citation accuracy, not statutory auditor approval.
- **Assessment depth is partial**: Live scope-gated checks run for HTTP/TLS headers, exposure paths (`.git`, `.env`, `.svn`, backups), same-origin crawl, OpenAPI discovery, and TCP connect/banner on the allowed port. `nmap`, `nuclei`, `nikto`, and `sqlmap` run only when installed and `ISHASTRA_EXTERNAL_SCANNERS` is not `0`, with fixed safe flags and profile time budgets. Authz differential, SSRF-OOB, dynamic validation, mobile manifest, and cloud config checks are still `unavailable`; affected jobs are marked `partial` and never clean.
- **Commercial payment gateway settlement is external**: Order creation, NPR/USD plans, and signed offline license issuance work out of the box; live eSewa, Khalti, ConnectIPS, or card settlement requires connecting your own merchant credentials.
- **Single-writer Node.js / PostgreSQL baseline**: Designed for single-host Cloud SQL or PostgreSQL deployments with TLS terminated at a reverse proxy.

## License & Acceptable Use

Released under the [Apache License 2.0](LICENSE). Use only against systems for which you hold explicit written authorization ([ACCEPTABLE_USE.md](ACCEPTABLE_USE.md)). Support policy: [SUPPORT.md](SUPPORT.md). Legal summaries: [Terms of Service](docs/legal/terms.md) · [Privacy Policy](docs/legal/privacy.md).

---

Authorization-first. Bilingual EN / नेपाली (`इशअस्त्र`). Built for real-world security governance and audit readiness.
