# Security Policy

**Version:** 4.0.2 · **Last updated:** 2026-12-23

IshAstra handles security assessment scopes, vendor readiness dossiers, and audit logs, so the platform itself enforces default-deny authorization, SSRF validation, tamper-evident audit chains, and non-leaky error handling. This policy defines supported versions, vulnerability reporting, security controls, and operational limits.

## Supported Versions

| Version | Supported | Notes |
|---|---|---|
| `4.0.2` (Node.js 22+, tested on Node.js 22 and 24) | Yes | Active maintenance and security fixes on `main` |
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
- `server.js`, `bin/ishastra.mjs` (Express 5 API, auth/MFA middleware, fail-closed audit gate, durable job queue, CLI)
- `lib/` (`scope_gate.js`, `ssrf_guard.js`, `egress_proxy.js`, `network_guard.js`, `network_guard_preload.mjs`, `scanner.js`, `job_queue.js`, `executive_report.js`, `adapters.js`, `permissions.js`, `audit_chain.js`, `rate_limit.js`, `compliance.js`, `mfa.js`, `trust_network.js`, `regulatory_controls.js`, `control_bundle.js`)
- `routes/` (`auth.js`, `regulatory_controls.js`, `approvals.js`)
- `src/` (`db/index.ts`, `db/schema.ts`, `db/store.ts`, `lib/firebase-admin.ts`)
- `public/` (`index.html`, `app.js`, `auth.js`, `executive-report.js`, `XSS` escaping, CSP/header expectations)
- `Dockerfile`, `docker-compose.yml`, and `scripts/egress-firewall.sh` handling

**Out of scope:**
- Operator infrastructure (Cloud SQL IAM, reverse proxy TLS configuration, DNS)
- Missing authentication on intentionally public endpoints (`/api/health`, `/api/ready`, `/api/auth/client-config`, `/api/public/passport/:id`)
- Denial-of-service requiring unbounded external traffic or unauthenticated local environment manipulation

## Security Model Summary

| Control | Implementation |
|---|---|
| **Default-Deny Scope Gate** | `checkScopeGate()` in `lib/scope_gate.js` validates normalized URLs, hosts (`include`/`exclude` + wildcards), `allowed_ports`, `expires_at`, and strict policy narrowing before assessments, adapter execution, passport probes (`HTTP 403`), and restart recovery; no default scope file is loaded when `ISHASTRA_SCOPE_FILE` is unset. Out-of-scope calls emit `scope_gate_denied`. |
| **SSRF, Scoped Proxy & Runtime Guard** | `lib/ssrf_guard.js`, `lib/egress_proxy.js`, and `lib/network_guard.js` block private/loopback/metadata hosts, pin DNS lookups, intercept out-of-scope `3xx` redirects (`403`), enforce runtime `net.connect`/`dns.lookup`/`fetch` hooks inside JS adapters and `--import`ed child plugins, pass `nmap -n`, `nuclei -dr`, and `sqlmap --ignore-redirects`, and enforce DNS SSRF + `ISHASTRA_WEBHOOK_ALLOWLIST` checks on webhooks. |
| **Fail-Closed Audit & Durable Queue** | `executeAssessmentCore` records `assessment_started`/`assessment_queued` via `appendAuditStrict()` *before* opening outbound sockets (`HTTP 503` if unavailable). Jobs persist across restarts (PostgreSQL or `lib/job_queue.js`) and re-check policy revocation and `expires_at` before resuming; `/api/assess/:jobId/cancel` aborts live controllers cleanly. |
| **Authentication, RBAC & MFA** | Server-side Firebase Admin ID-token verification (`src/lib/firebase-admin.ts`) requiring verified emails; production startup refuses to run without `ISHASTRA_ALLOWED_EMAILS` or `ISHASTRA_ALLOWED_DOMAINS`. Issued API keys are stored as SHA-256 hashes (raw secret returned once, legacy plaintext migrated on use) and default to least-privilege `operator` role; scope/permit mutations require `approver`+. RFC 6238 TOTP MFA state is stored per workspace (`lib/mfa.js`). |
| **Tenant Isolation & Scopes** | Assessment jobs, findings, assets, policies, authorization scopes, Trust Passports, permits, evidence bundles, PTaaS reviews, API key listings, audit reads (`/api/overview`, `/api/audit/verify`), and PTaaS retest credits are isolated to the caller's workspace (admin workspace sees all). Platform settings, tenant creation, integrations, and workspace reset require the admin workspace. |
| **Workspace Target Quotas** | Workspace tiers map to `getEntitlementsForTier()` in `lib/permissions.js`; assessment creation enforces `max_targets` with HTTP `402`. Seat and tenant-count limits are not enforced automatically. |
| **SQL Safety** | Drizzle ORM parameterized queries (`src/db/store.ts`) against PostgreSQL; generic sanitized client errors so SQL details never reach callers. |
| **Audit Integrity & SIEM Export** | Hash-chained `audit_entries` (`prev_hash` → `chain_hash`) sealed with SHA-256 or HMAC-SHA256 (`ISHASTRA_AUDIT_HMAC_KEY`), verified from genesis in PostgreSQL (keyset-paginated) or via signed checkpoints past 5,000 in-memory entries (`/api/audit/verify`), and streamable as NDJSON/CEF via `/api/audit/export`. |
| **Signed Artifacts & Reports** | Purpose-separated canonical-JSON HMAC signatures for evidence bundles (`POST /api/evidence/verify`), executive reports (`POST /api/reports/executive/verify`), Trust Passports (`ISHASTRA_PASSPORT_SECRET`), and Safe-Harbor permits (`PERMIT.*` with DB revocation list). |
| **HTTP Headers** | Content-Security-Policy, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP, nosniff, and HSTS on HTTPS/production responses. |
| **Live Header Probe & Anti-Bot Handling** | `runSafeHeaderProbe()` detects Vercel, Cloudflare, and AWS WAF challenge responses, never scores challenge-page headers, and marks affected assessments `partial` with a `challenge_blocked` reason instead of reporting false findings. |
| **Container Hardening** | Non-root `node` user in `node:22-alpine` (`Dockerfile`, including `firebase-config.json`), read-only filesystem with dropped capabilities in `docker-compose.yml`, plus operator UID firewall template (`scripts/egress-firewall.sh`). |

## Documented Limitations

See [CLAIMS.md](CLAIMS.md) for the complete matrix:
- **No third-party security audit or compliance certificate** (no SOC 2, ISO 27001, or PCI DSS attestation yet; external pentest targeted Q2 2027).
- **Compliance outputs are control mappings**, not regulatory sign-off.
- **Single-writer PostgreSQL baseline**: Designed for single-host Cloud SQL / PostgreSQL rather than multi-writer distributed active/active clustering.
- **External Scanner & OS-Level Egress Limits**: Proxy routing, redirect blocking, and `nmap -n` IP pinning are verified in automated tests with our real local egress proxy, child-process preload guard, and `runBinary` test harnesses, where `nmap`, `nuclei`, `nikto`, and `sqlmap` are optional external binaries and are not bundled. On pilot hosts, arbitrary native binaries that open raw non-proxy sockets require Linux network namespaces or `scripts/egress-firewall.sh` (`CAP_NET_ADMIN`) for kernel-level default-deny enforcement. All 10 built-in adapters execute safe, non-destructive, scope-gated checks; external binaries stay disabled by default unless `ISHASTRA_EXTERNAL_SCANNERS=1` (`true`/`on`/`yes`). OOB SSRF callbacks, APK/IPA binary manifest parsing, and AWS/Azure/GCP IAM API auditing still require external tooling or cloud credentials.
- **Residency setting is platform-wide**: `residency_region` and default free credit seed live in `platformSettings`; per-workspace MFA enrollment and consumed PTaaS retest credits are isolated per tenant.

## Operator Hardening Checklist

- [ ] Set `NODE_ENV=production` and populate unique 32-byte secrets for `ISHASTRA_API_KEY`, `ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_BUNDLE_SECRET`, and `ISHASTRA_PASSPORT_SECRET`
- [ ] Configure PostgreSQL (`SQL_HOST`, `SQL_DB_NAME`, `SQL_USER`, `SQL_PASSWORD`) and apply migrations with `npm run db:migrate`
- [ ] Configure an explicit signed/reviewed scope file via `ISHASTRA_SCOPE_FILE` (or approve scope via `POST /api/scope`) — there is no default fallback
- [ ] Set `ISHASTRA_ADMIN_EMAILS` and at least one of `ISHASTRA_ALLOWED_EMAILS` / `ISHASTRA_ALLOWED_DOMAINS` (required in production) before enabling Google Sign-In
- [ ] Terminate HTTPS TLS at your reverse proxy or ingress in front of port `3000`
- [ ] Configure automated off-host `pg_dump` backups and test a restore before go-live
- [ ] Verify `/api/ready`, `/api/compliance/verify`, and `/api/audit/verify` after deployment
