# Security Policy

**Version:** 4.0.2 · **Last updated:** 2026-12-22

IshAstra handles security assessment scopes, vendor readiness dossiers, and audit logs, so the platform itself enforces default-deny authorization, SSRF validation, tamper-evident audit chains, and non-leaky error handling. This policy defines supported versions, vulnerability reporting, security controls, and honest operational limits.

## Supported Versions

| Version | Supported | Notes |
|---|---|---|
| `4.0.2` (Node.js 22 runtime) | Yes | Active maintenance and security fixes on `main` |
| `< 4.0.2` | No | Upgrade to `4.0.2` |

Only the latest release line on `main` receives security updates.

## Reporting a Vulnerability

**Please do not open a public GitHub issue for a security vulnerability.**

1. Open a private advisory at <https://github.com/hacker-194/IshAstra/security/advisories/new>.
2. Describe the affected route/file, security impact, and minimal reproduction steps.
3. Only verify issues against hosts or environments you own or have explicit permission to test.

There is currently **no paid cash bug bounty program** or commercial SLA; researchers following coordinated disclosure receive safe harbor against IshAstra legal action on owned/authorized test environments and public advisory credit (unless anonymity is requested). An independent external penetration test and third-party security audit are targeted in [ROADMAP.md](ROADMAP.md) prior to enterprise GA.

### Disclosure Targets

| Step | Target |
|---|---|
| Acknowledgment | 5 business days |
| Triage & severity assessment | 10 business days |
| Patch or documented mitigation | 90 days for high/critical issues |
| Advisory credit | Credited in the advisory unless anonymity is requested |

## Security Scope

**In scope:**
- `server.js` (Express 5 API, auth/MFA middleware, workspace isolation, SIEM export)
- `lib/` (`scope_gate.js`, `ssrf_guard.js`, `adapters.js`, `permissions.js`, `audit_chain.js`, `rate_limit.js`, `compliance.js`, `mfa.js`, `licensing.js`, `trust_network.js`)
- `src/` (`db/index.ts`, `db/schema.ts`, `db/store.ts`, `lib/firebase-admin.ts`)
- `public/` (`index.html`, `app.js`, `auth.js`, XSS escaping, CSP/header expectations)
- `Dockerfile`, `docker-compose.yml`, `examples/docker-compose.postgres.yml`, and `scope.example.json` handling

**Out of scope:**
- Operator infrastructure (Cloud SQL IAM, reverse proxy TLS configuration, DNS)
- Missing authentication on intentionally public endpoints (`/api/health`, `/api/ready`, `/api/auth/client-config`, `/api/public/passport/:id`)
- Denial-of-service requiring unbounded external traffic or unauthenticated local environment manipulation

## Security Model Summary

| Control | Implementation |
|---|---|
| **Default-Deny Scope Gate** | `checkScopeGate()` in `lib/scope_gate.js` validates normalized URLs, hosts (`include`/`exclude` + wildcards), and `allowed_ports` before assessment creation; out-of-scope calls return `403` and record `scope_gate_denied`. |
| **SSRF Protection** | `validateExternalUrl()` and `runSafeHeaderProbe()` in `lib/ssrf_guard.js` restrict webhooks and vendor probes to `http:`/`https:`, block RFC 1918, loopback, link-local (`169.254.169.254`), CGNAT, and private IPv6 ranges, and connect to the validated DNS address via a pinned lookup (no second resolution, no redirects). |
| **Authentication, RBAC & MFA** | Server-side Firebase Admin ID-token verification (`src/lib/firebase-admin.ts`); issued API keys stored as SHA-256 hashes (raw secret returned once, legacy plaintext migrated on use); non-admin Firebase users get a personal non-admin workspace, admin access requires `ISHASTRA_ADMIN_EMAILS` or matching workspace owner email, optional `ISHASTRA_ALLOWED_EMAILS` / `ISHASTRA_ALLOWED_DOMAINS` allowlist; RFC 6238 TOTP MFA state per workspace (`lib/mfa.js`); org memberships require minimum roles and anti-escalation checks (`lib/permissions.js`). |
| **Tenant Isolation & Scopes** | Assessment jobs, findings, assets, policies, authorization scopes, Trust Passports, roll-calls, permits, evidence bundles, PTaaS reviews, API key listings, orders, and audit reads are scoped to the caller's workspace (admin workspace sees all). Each workspace has its own scope document (`scopes` collection; admin scope remains in `active_scope`). Platform settings, tenant creation, integrations, partners, license keys, and workspace reset require the admin workspace. |
| **Plan-Tier Limits** | Workspace tiers map to `COMMERCIAL_PLANS` entitlements: compliance pack export, roll-calls, permits, and integrations need `standard`+; PTaaS review queue needs `pro`+; white-label partners need `enterprise`+; assessment creation enforces `max_targets` with HTTP `402`. Seat and tenant-count limits are not enforced automatically. |
| **SQL Safety** | Drizzle ORM parameterized queries (`src/db/store.ts`) against PostgreSQL; generic sanitized client errors so SQL details never reach callers. |
| **Audit Integrity & SIEM Export** | Hash-chained `audit_entries` (`prev_hash` → `chain_hash`) sealed with SHA-256 or HMAC-SHA256 (`ISHASTRA_AUDIT_HMAC_KEY`), verifiable via `/api/audit/verify` and streamable as NDJSON/CEF via `/api/audit/export`. |
| **Signed Artifacts** | Purpose-separated HMAC signatures for evidence bundles (`ISHASTRA_BUNDLE_SECRET`), Trust Passports & Roll-Call attestations (`ISHASTRA_PASSPORT_SECRET`), Safe-Harbor permits (`PERMIT.*` with DB revocation list), and commercial licenses (`ISHASTRA_LICENSE_SECRET`). |
| **HTTP Headers** | Content-Security-Policy, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP, nosniff, and HSTS on HTTPS/production responses. |
| **Container Hardening** | Non-root `node` user in `node:22-alpine` (`Dockerfile`), read-only filesystem with dropped capabilities in `docker-compose.yml`. |

## Documented Limitations

See [CLAIMS.md](CLAIMS.md) for the complete matrix:
- **No third-party security audit or compliance certificate** (no SOC 2, ISO 27001, or PCI DSS attestation yet; external pentest targeted Q2 2027).
- **Compliance outputs are control mappings**, not regulatory sign-off.
- **Single-writer PostgreSQL baseline**: Designed for single-host Cloud SQL / PostgreSQL rather than multi-writer distributed active/active clustering.
- **Assessment adapters**: Live scope-gated checks cover HTTP/TLS headers, exposure paths, same-origin crawl, OpenAPI discovery, and TCP connect/banner. External binaries (`nmap`, `nuclei`, `nikto`, `sqlmap`) run only when installed and `ISHASTRA_EXTERNAL_SCANNERS` is not `0`, using fixed arguments and the profile time budget; disable them with `ISHASTRA_EXTERNAL_SCANNERS=0`. External tools resolve DNS themselves after the target is validated, so a small DNS-rebinding window remains; `authz`, `ssrf-oob`, `dynamic-validation`, `mobile`, and `cloud-config` adapters remain unavailable and honest.
- **Platform settings are workspace-wide**: `mfa_required`, residency, and retest credits are platform-level settings managed by the admin workspace; per-workspace MFA enrollment and state are isolated.

## Operator Hardening Checklist

- [ ] Set `NODE_ENV=production` and populate unique 32-byte secrets for `ISHASTRA_API_KEY`, `ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_BUNDLE_SECRET`, `ISHASTRA_LICENSE_SECRET`, and `ISHASTRA_PASSPORT_SECRET`
- [ ] Configure PostgreSQL (`SQL_HOST`, `SQL_DB_NAME`, `SQL_USER`, `SQL_PASSWORD`) and push schema with `drizzle-kit`
- [ ] Restrict `scope.example.json` (`ISHASTRA_SCOPE_FILE`) strictly to authorized hostnames and ports
- [ ] Set `ISHASTRA_ADMIN_EMAILS` (and optionally `ISHASTRA_ALLOWED_EMAILS` / `ISHASTRA_ALLOWED_DOMAINS`) before enabling Google Sign-In in production
- [ ] Terminate HTTPS TLS at your reverse proxy or ingress in front of port `3000`
- [ ] Configure automated off-host `pg_dump` backups and test a restore before go-live
- [ ] Verify `/api/ready`, `/api/compliance/verify`, and `/api/audit/verify` after deployment
