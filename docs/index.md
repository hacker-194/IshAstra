# IshAstra Documentation

**Authorization-first security assessment.** IshAstra checks every assessment request against an authorized scope gate before execution and persists tamper-evident audit evidence in PostgreSQL.

## Active Runtime Quick Start (Node.js 22 / Express 5)

```bash
git clone https://github.com/hacker-194/IshAstra.git
cd IshAstra
cp .env.example .env
npm install

# Optional: configure PostgreSQL (SQL_HOST, SQL_DB_NAME, SQL_USER, SQL_PASSWORD, SQL_ADMIN_*)
npx drizzle-kit push --config=src/db/drizzle.config.ts --force

npm run lint
npm start
```

Open `http://127.0.0.1:3000`. Leave `SQL_*` and `ISHASTRA_API_KEY` empty only for local in-memory preview mode.

## What IshAstra Provides

- **Scope Gate (`server.js`, `scope.example.json`)** — Default-deny validation of scheme, normalized hostname, wildcard includes/excludes, and `allowed_ports` before assessment creation.
- **PostgreSQL Persistence (`src/db/*`)** — Drizzle ORM persistence across `users`, `workspace_state`, `workspace_records`, `audit_entries`, and `revoked_permit_ids`, with automatic in-memory preview fallback.
- **Authentication & MFA (`src/lib/firebase-admin.ts`, `public/auth.js`, `lib/mfa.js`)** — Firebase Google Sign-In ID tokens, Bearer API keys, and pure-Node RFC 6238 TOTP 2FA with `scrypt` recovery codes.
- **Nepal & Asia Compliance (`lib/compliance.js`)** — NTA Cyber Security Byelaw 2077 (clauses 31, 49, 53–56), NRB CRG 2023 (§§141, 145–147, 155–156, 159), NCSP 2023, and 7 regional Asian frameworks with Bikram Sambat dates and automated `20/20` self-verification.
- **Trust Passport, 6h Emergency Roll-Call & Safe-Harbor Permits (`lib/trust_network.js`)** — Signed `PASSPORT.*` readiness cards, SSRF-guarded header probes, `ATTEST.*` roll-call coordination with regulator dossier export, and `PERMIT.*` kill-switch testing permits.

## Core Guides

| Topic | Document |
|---|---|
| Local Development | [quickstart/local-dev.md](quickstart/local-dev.md) |
| Production Deployment | [quickstart/production.md](quickstart/production.md) |
| Startup Readiness Checklist | [operations/startup-readiness.md](operations/startup-readiness.md) |
| API & Google Sign-In Authentication | [api/authentication.md](api/authentication.md) |
| Known Limitations | [operations/limitations.md](operations/limitations.md) |
| Security Review Controls | [security-review.md](security-review.md) |
| Licensing & Commercial Tiers | [pricing.md](pricing.md) |
| Supply Chain & Releases | [supply-chain.md](supply-chain.md) |

## Project Status & Legal

- Beta `4.0.2` is ready for supervised pilots and single-host PostgreSQL / Cloud SQL deployments; see [CLAIMS.md](../CLAIMS.md) for what is verified vs. external certifications.
- License: [Apache-2.0](../LICENSE) · Acceptable use: [ACCEPTABLE_USE.md](../ACCEPTABLE_USE.md)
- Legal summaries: [Terms of Service](legal/terms.md) · [Privacy Policy](legal/privacy.md)
