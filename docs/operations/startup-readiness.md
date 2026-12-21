# Startup Readiness Checklist

**Version:** 4.0.2 · **Updated:** 2026-12-21

This checklist separates implemented engineering controls from external business, legal, and audit actions an operator or founder must complete before regulated commercial rollout.

## Engineering & Security Controls

| Item | Status | Evidence / Next Step |
|---|---|---|
| **Runtime & Container Build** | Done | Node.js 22 + Express 5 (`tsx server.js`), non-root `node:22-alpine` `Dockerfile`, hardened `docker-compose.yml` |
| **PostgreSQL Persistence** | Done | Drizzle ORM (`src/db/*`) tested against Cloud SQL (`asia-south1`); `5` tables verified (`users`, `workspace_state`, `workspace_records`, `audit_entries`, `revoked_permit_ids`) |
| **Authentication & MFA** | Done | Firebase Google Sign-In (`src/lib/firebase-admin.ts`, `public/auth.js`), Bearer API keys, RFC 6238 TOTP MFA + recovery codes (`lib/mfa.js`) |
| **Default-Deny Scope Gate & SSRF Guard** | Done | `checkScopeGate()` returns `403` on out-of-scope targets; `validateExternalUrl()` & `runSafeHeaderProbe()` block loopback/private/metadata IPs |
| **Compliance Self-Verifier (`20/20`)** | Done | `GET /api/compliance/verify` validates NTA Byelaw 2077, NRB CRG 2023, NCSP 2023, 7 Asian frameworks, Bikram Sambat dates, and zero legacy brand leaks |
| **Trust Passport, 6h Roll-Call & Safe-Harbor Permits** | Done | Signed `PASSPORT.*`, `ATTEST.*`, and `PERMIT.*` tokens with DB-backed permit revocation (`revoked_permit_ids`) |
| **CI/CD & Container Security Gates** | Done | GitHub Actions (`ci.yml`, `codeql.yml`, `security-scan.yml`, `docker-security.yml`, `docs.yml`, `dco.yml`) |
| **Independent Security Audit / Pentest** | Owner | Commission external third-party penetration test prior to BFSI GA |
| **Automated `node:test` Expansion** | Planned | Expand unit test matrix alongside existing CI API smoke suite |

## Product, Legal & Commercial Setup

| Item | Status | Next Step |
|---|---|---|
| **License & Acceptable Use** | Done | Apache-2.0 (`LICENSE`), `ACCEPTABLE_USE.md`, `DCO`, `SECURITY.md` |
| **Legal Policies** | Partial | Plain-language `docs/legal/terms.md` & `docs/legal/privacy.md`; review with legal counsel for commercial SaaS/DPA contracts |
| **Production Signing Secrets** | Owner | Provision fixed 32-byte keys in deployment secret manager (`ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_BUNDLE_SECRET`, `ISHASTRA_LICENSE_SECRET`, `ISHASTRA_PASSPORT_SECRET`) |
| **Payment Gateway Settlement** | Owner | NPR/USD orders and offline licenses work; connect live eSewa / Khalti / ConnectIPS / Stripe merchant API keys if automated checkout settlement is needed |
| **Local Jurisdictional Licensing** | Owner | Obtain any required local cybersecurity service provider licenses (e.g., CSRO, NACSA, CERT-In, Decree 332/2026) where operating commercially |

## Release & Startup Verdict

IshAstra `4.0.2` is **ready for supervised customer pilots and production-backed single-host PostgreSQL deployments**. Enterprise bank/regulator production contracts requiring SOC 2 / ISO 27001 certification, an independent third-party pentest report, or automated merchant payment settlement depend on completing the **Owner** items above.
