# Security Review Process

**Last updated:** 2026-12-21

This document summarizes the active security checks and boundaries verified in the IshAstra Node.js 22 / Express 5 / PostgreSQL / Firebase codebase.

## Outbound & Trust Boundary Audit

| Boundary | Location | Control |
|---|---|---|
| **Assessment Target Scope** | `server.js` (`checkScopeGate`) | Validates URL scheme (`http:`/`https:`), host against `exclude` and `include` wildcard rules, and port against `allowed_ports` before creating assessments. Out-of-scope calls return `403` and append `scope_gate_denied`. |
| **Webhook & Header Probes (SSRF)** | `server.js` (`validateExternalUrl`, `runSafeHeaderProbe`) | Allows only public `http:`/`https:` URLs, blocks loopback/RFC 1918/CGNAT/link-local/metadata IPs (`169.254.169.254`) + private IPv6, resolves DNS first and rejects private resolved A/AAAA IPs, and disables HTTP redirects (`redirect: 'manual'`). |
| **Browser Identity** | `public/auth.js`, `src/lib/firebase-admin.ts` | Short-lived Firebase ID tokens fetched on demand; never saved in `localStorage`/`sessionStorage`; verified server-side via `firebase-admin`. |
| **SQL Persistence** | `src/db/store.ts`, `src/db/schema.ts` | Parameterized Drizzle ORM queries over PostgreSQL; errors sanitized before returning HTTP responses. |
| **Browser XSS & Headers** | `server.js`, `public/app.js` | `escapeHtml()` on rendered inputs, `X-Content-Type-Options: nosniff`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Referrer-Policy`, sanitized `X-Request-ID`, `Cache-Control: no-store` on `/api/*` and `/auth/*`. |

## Automated CI Gates

Every push and pull request runs:
- `.github/workflows/ci.yml`: tracked-secret refusal, `npm run lint`, `npm run build`, legacy-brand/unsafe-dialog check, and full end-to-end HTTP smoke suite
- `.github/workflows/codeql.yml`: CodeQL `javascript-typescript` analysis
- `.github/workflows/security-scan.yml`: `npm audit`, TruffleHog secret scanning, production license check, Hadolint, and `docker compose config`
- `.github/workflows/docker-security.yml`: `Dockerfile` build + Trivy vulnerability scan + Hadolint

## Vulnerability Reporting

Report security issues privately via GitHub Security Advisories as documented in [SECURITY.md](../../SECURITY.md).
