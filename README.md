<div align="center">

# IshAstra · इशअस्त्र
### Authorized Security Assessment, Audit Evidence & Supply-Chain Trust Platform

[![Node.js Version](https://img.shields.io/badge/node-%3E%3D22.0.0-brightgreen.svg)](https://nodejs.org/)
[![PostgreSQL](https://img.shields.io/badge/database-PostgreSQL%2015%2B-blue.svg)](https://www.postgresql.org/)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Status](https://img.shields.io/badge/status-Beta%204.0.2-orange.svg)](ROADMAP.md)

*Security work you can prove.*

</div>

---

## Overview

**IshAstra** is an authorization-first security assessment, tamper-evident audit evidence, and supply-chain Trust Passport workbench tailored for regulated enterprises, financial institutions, and telecommunication operators in Nepal and Asia. 

Designed to eliminate security hand-waving, IshAstra enforces strict default-deny written scope gates before executing any check, records immutable hash-chained audit trails in PostgreSQL, maps findings directly against NTA, NRB, NCSP, and regional Asian compliance frameworks, and issues cryptographically signed verification tokens for vendor readiness and safe-harbor testing.

> **Production Status:** Beta `4.0.2`. No independent third-party penetration test, SOC 2, ISO 27001, or PCI DSS certification has been issued yet. Review [CLAIMS.md](CLAIMS.md) and [SECURITY.md](SECURITY.md) before deploying to regulated production environments.

---

## Core Capabilities

* **Default-Deny Scope Gate (`checkScopeGate`)**: Validates assessment targets against authorized include/exclude patterns and allowed ports before execution; unauthorized targets receive HTTP `403` and record an immutable audit denial.
* **SSRF-Guarded Live Probes (`lib/ssrf_guard.js`)**: Resolves target hostnames via DNS lookup, blocks loopback, RFC 1918, link-local, cloud metadata (`169.254.169.254`), and private ranges, and pins connection to the verified IP without secondary resolution or redirect following.
* **PostgreSQL Persistence & In-Memory Fallback**: Drizzle ORM schema (`users`, `workspace_state`, `workspace_records`, `audit_entries`, `revoked_permit_ids`) backed by `pg.Pool`. Falls back to an in-memory preview store when database variables are unset.
* **Identity, RBAC & MFA**: Firebase Google ID-token verification, SHA-256-hashed Bearer API keys, per-workspace RFC 6238 TOTP MFA with scrypt recovery codes, and strict workspace isolation.
* **Tamper-Evident Audit Trail**: Hash-chained audit entries (`prev_hash` → `chain_hash`) sealed with SHA-256 or HMAC-SHA256 (`ISHASTRA_AUDIT_HMAC_KEY`), verifiable live and exportable in NDJSON or CEF format for SIEM ingestion.
* **Trust Passports & Emergency Roll-Call**: Cryptographically signed vendor readiness cards (`PASSPORT.*`), 6-hour emergency CVE response roll-call coordination (`ATTEST.*`), and time-boxed Safe-Harbor testing permits (`PERMIT.*`) with instant DB-backed kill-switch revocation.
* **Multi-Framework Compliance Engine**: Source-aligned mapping for NTA Byelaw 2077, NRB CRG 2023, NCSP, and 7 Asian frameworks with automated `20/20` accuracy verification and Bikram Sambat date formatting.

---

## Quick Start

Requires **Node.js 22+** (or Node.js 20+).

```bash
# 1. Clone and install dependencies
git clone https://github.com/hacker-194/IshAstra.git
cd IshAstra
npm install

# 2. Configure environment variables
cp .env.example .env

# 3. Run syntax linting & test suite
npm run lint
npm test

# 4. Start development server on port 3000
npm start
```

Open `http://localhost:3000` in your browser. 

*If `SQL_*` variables are omitted, IshAstra runs in single-user local preview mode with in-memory storage.*

---

## Production Deployment (PostgreSQL & Docker)

1. Populate production secrets (`ISHASTRA_API_KEY`, `ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_BUNDLE_SECRET`, `ISHASTRA_LICENSE_SECRET`, `ISHASTRA_PASSPORT_SECRET`) and PostgreSQL connection variables in `.env`.
2. Push Drizzle schema and run preflight checks:
   ```bash
   npx drizzle-kit push --config=src/db/drizzle.config.ts --force
   npm run preflight
   ```
3. Run via Docker Compose or native Node.js process behind a TLS reverse proxy:
   ```bash
   docker compose -f examples/docker-compose.postgres.yml up -d --build
   curl -fsS http://localhost:3000/api/ready
   ```

See [DEPLOYMENT.md](DEPLOYMENT.md) for production hardening, backups (`pg_dump`), and TLS termination.

---

## Architecture & Project Structure

| Directory / File | Responsibility |
|---|---|
| `server.js` | Express 5 API server, security headers, auth/MFA middleware, Scope Gate, and evidence routes |
| `src/db/` | Drizzle ORM schema, connection pool, and PostgreSQL store implementation |
| `lib/scope_gate.js`, `lib/ssrf_guard.js` | Scope matching rules and DNS-pinned SSRF protection |
| `lib/adapters.js`, `lib/scanner.js` | Assessment profiles, built-in checks, external tool runners, SARIF and CI summaries |
| `lib/compliance.js` | NTA/NRB/NCSP compliance frameworks, Bikram Sambat calendar, and registry verifier |
| `lib/audit_chain.js` | Hash-chained audit trail and SIEM log formatters |
| `lib/mfa.js`, `lib/permissions.js` | RFC 6238 TOTP MFA, scrypt recovery codes, and RBAC workspace permissions |
| `lib/trust_network.js`, `lib/licensing.js` | Trust Passports, roll-call dossiers, testing permits, and offline licensing |
| `public/` | Bilingual English / नेपाली (`इशअस्त्र`) SPA and browser authentication |
| `tests/` | Comprehensive Node.js test suite (`node --test tests/*.test.js`) |

---

## Documentation Index

| Guide | Description |
|---|---|
| [Architecture](ARCHITECTURE.md) | Component breakdown, data flow diagrams, and security boundaries |
| [Deployment Operations](DEPLOYMENT.md) | Environment setup, PostgreSQL schema push, Docker Compose, and backups |
| [Security Policy](SECURITY.md) | Vulnerability disclosure, threat model, and operator hardening checklist |
| [Claims & Verification](CLAIMS.md) | Implemented controls, partial test coverage, and regulatory disclaimers |
| [Roadmap](ROADMAP.md) | Current beta milestone status and planned Q1/Q2 2027 milestones |
| [Examples & Profiles](examples/README.md) | Scope JSON files, profile time budgets, and quickstart demo script |
| [Acceptable Use Policy](ACCEPTABLE_USE.md) | Mandatory rules of engagement for authorized security testing |

---

## License & Compliance

Distributed under the **Apache License 2.0**. See [LICENSE](LICENSE), [NOTICE](NOTICE), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). 

> **Important:** IshAstra is an authorized security assessment utility. Use strictly under written authorization in accordance with [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md) and applicable legal frameworks.
