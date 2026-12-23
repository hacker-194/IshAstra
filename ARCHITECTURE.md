# IshAstra Architecture

IshAstra is a **security assessment, audit evidence and supply-chain readiness platform** that enforces default-deny scope gates, records tamper-evident audit chains in PostgreSQL, and exports regulatory compliance packs, Trust Passports, and Safe-Harbor testing permits.

## Active Runtime Architecture (Node.js 22+ / Express 5 / PostgreSQL or in-memory)

| Layer | Files | Responsibility |
|---|---|---|
| **API Server & Scope Gate** | `server.js`, `bin/ishastra.mjs`, `lib/scope_gate.js` | Express 5 REST API on port `3000`, CLI entrypoint (`start`/`demo`/`preflight`), default-deny Scope Gate (`include`/`exclude`, `allowed_ports`, `expires_at`, strict policy narrowing, server-generated policy IDs, policy revocation), security headers (CSP, `X-Frame-Options`, `Permissions-Policy`, `COOP`, `nosniff`, `Referrer-Policy`, HSTS on HTTPS, `no-store` on APIs), fail-closed audit gating, and graceful `SIGTERM`/`SIGINT` shutdown. |
| **Network Egress & Scanner Sandbox** | `lib/ssrf_guard.js`, `lib/egress_proxy.js`, `lib/network_guard.js`, `lib/network_guard_preload.mjs`, `lib/scanner.js`, `scripts/egress-firewall.sh` | Pinned DNS probes, scoped HTTP/CONNECT egress proxy with out-of-scope redirect interception (`403`), Node runtime socket/DNS/`fetch` Policy hooks (`AsyncLocalStorage` + child preload), 10 live non-destructive built-in checks, `nmap -n`, `nuclei -dr`, `sqlmap --ignore-redirects`, and an operator Linux/Docker `iptables` firewall template. |
| **Durable Queue & Database Persistence** | `lib/job_queue.js`, `src/db/schema.ts`, `src/db/index.ts`, `src/db/store.ts`, `scripts/migrate.mjs`, `scripts/backup-db.sh`, `scripts/restore-db.sh` | Drizzle ORM backed by `pg.Pool` (`SQL_*`), atomic queued-job claiming (`tryClaimQueuedJob`), advisory scheduler lock (`withSchedulerLock`), local queue snapshots with signed audit checkpoints (`ISHASTRA_JOB_QUEUE_FILE`), startup recovery with scope/revocation revalidation, `AbortController` live job cancellation, and backup/restore scripts. |
| **Identity, Tenant Isolation & MFA** | `src/lib/firebase-admin.ts`, `public/auth.js`, `lib/mfa.js`, `lib/permissions.js`, `firebase-config.json` | Firebase Admin ID token verification (requiring verified emails and production sign-in allowlists), SHA-256-hashed Bearer API keys with least-privilege roles (`viewer`, `operator`, `approver`, `admin`), per-workspace RFC 6238 TOTP MFA with `scrypt`-hashed recovery codes, and workspace-isolated jobs, findings, audit reads, compliance counts, and retest credits. |
| **Compliance & Signed Reports** | `lib/compliance.js`, `lib/executive_report.js`, `lib/audit_chain.js` | Source-aligned NTA Byelaw 2077, NRB CRG 2023, NCSP 2023, and 7 Asian frameworks plus canonical-JSON HMAC-signed evidence bundles, executive audit reports (`/api/reports/executive/verify`), and signed audit checkpoints verified from PostgreSQL via keyset pagination. |
| **Trust Network & Permits** | `lib/trust_network.js` | Trust Passport (`PASSPORT.*`) due-care scoring/signing, SSRF-blocked safe header probes, and Safe-Harbor Digital Testing Permits (`PERMIT.*`) with persisted kill-switch revocation. |
| **Ops & Web Frontend** | `examples/Caddyfile`, `public/index.html`, `public/app.js`, `public/auth.js`, `public/executive-report.js`, `public/styles.css`, `public/design-tokens.css` | Caddy TLS reverse-proxy template and bilingual English / नेपाली (`इशअस्त्र`) SPA with print-ready Trust Passport certificates. |

## System Data Flow

```mermaid
flowchart TD
    Client["Client (Browser SPA / CI Runner)"] --> Edge["Edge Gateway (:3000)<br/>(CSP · HSTS · Rate Limiter · Firebase/API Key Auth · TOTP MFA)"]
    Edge --> Hydrate["DB State Sync<br/>ensureDbHydrated()"]
    Hydrate --> Gate{"Scope Gate<br/>checkScopeGate()"}
    
    Gate -->|"Rejected"| AuditDeny["Log Audit: scope_gate_denied<br/>Return HTTP 403 Forbidden"]
    Gate -->|"Authorized"| SSRF["SSRF Guard<br/>DNS Lookup -> Validate Public IP -> Pin Socket"]
    
    SSRF --> Probe["Live Inspection Suite<br/>(10 Built-In Scope-Gated Checks + Optional External Binaries)"]
    Probe --> Synthesis["Compliance and SARIF Synthesis<br/>(NTA 2077 · NRB CRG 2023 · NCSP)"]
    
    Synthesis --> Persist["PostgreSQL Persistence (Drizzle ORM)<br/>(Jobs · Findings · Workspaces · Cluster Rev)"]
    Synthesis --> AuditLedger["Hash-Chained Audit Ledger<br/>(prev_hash -> chain_hash)"]
```

## Database Schema (`src/db/schema.ts`)

| Table | Purpose |
|---|---|
| `users` | Authenticated operator identities (`uid`, `email`, `display_name`, `role`, timestamps). |
| `workspace_state` | Key/value JSONB singletons (`platform_settings`, legacy admin `mfa_state`, `active_scope`). |
| `workspace_records` | Collections keyed by `(collection, record_id)` for tenants, per-workspace MFA states, API keys (hashed secrets), policies, organizations, teams, memberships, jobs, assets, findings, evidence bundles, PTaaS reviews, integrations, passports, and permits. |
| `audit_entries` | Hash-chained audit log (`seq`, `entry_id`, `event`, `target`, `tenant_id`, `actor_uid`, `prev_hash`, `chain_hash`, JSONB `payload`). |
| `revoked_permit_ids` | Persistent kill-switch revocation registry for `PERMIT.*` tokens. |

## Security Boundaries & Design Guarantees

1. **Authorization Before Assessment (`checkScopeGate`)**: Every assessment target is normalized and matched against explicit `exclude` patterns, `include` patterns (exact or `*.domain`), and `allowed_ports` in the caller workspace's scope document (`scopes` collection per workspace; admin workspace scope in `active_scope`). Unauthorized targets receive HTTP `403` and emit an audited `scope_gate_denied` record.
2. **SSRF Guard (`validateExternalUrl` & `runSafeHeaderProbe`)**: Webhook endpoints and Trust Passport header probes permit only `http:`/`https:`, reject loopback, RFC 1918, carrier-grade NAT (`100.64.0.0/10`), IPv6 ULA/link-local, numeric IPs, and cloud metadata (`169.254.169.254`), validate all resolved DNS addresses, and then connect using the validated IP with a pinned `lookup` (no second DNS resolution) and no redirect following. Header probes also detect Vercel, Cloudflare, and AWS WAF anti-bot challenges and never score challenge-page headers.
3. **Token, Secret Hygiene & Tenant Isolation**:
   - Browser clients obtain short-lived Firebase ID tokens on demand via `getFreshIdToken()` and never persist auth tokens in browser storage.
   - Issued API keys are stored as SHA-256 hashes; the raw secret is returned once. Legacy plaintext keys are migrated on first successful use. Integration secrets are masked on read (`secret_configured: true`).
   - Jobs, findings, assets, policies, scopes, Trust Passports, permits, evidence bundles, PTaaS reviews, API keys, and audit reads are filtered to the caller's workspace (admin workspace sees all). Platform settings, tenants, integrations, and workspace reset are admin-only.
   - Workspace tiers define `max_tenants` and `max_targets` quotas in `lib/permissions.js` (`getEntitlementsForTier`); assessment creation enforces `max_targets` per tier with HTTP `402`.
   - Database errors are logged server-side and returned to API callers only as generic non-leaky HTTP messages.
4. **Tamper-Evident Audit & Signed Artifacts**:
   - Every audit entry links `prev_hash` → `chain_hash` using SHA-256 or HMAC-SHA256 (`ISHASTRA_AUDIT_HMAC_KEY`), verifiable from genesis in PostgreSQL (batched keyset scan) or via signed memory-eviction checkpoints when running without SQL (`GET /api/audit/verify`).
   - Evidence bundles, Trust Passports (`PASSPORT.*`), and Safe-Harbor Permits (`PERMIT.*`) are HMAC-signed with separate purpose-scoped keys.

## Deployment Constraints

- **Database Topology**: Designed for single-host PostgreSQL / Cloud SQL (`SQL_POOL_MAX`, default 20 pool connections). PostgreSQL advisory locks (`pg_advisory_xact_lock` for audit chaining, `pg_try_advisory_lock` for scheduled scans) and atomic queued-job claiming (`tryClaimQueuedJob`) prevent duplicate execution across replicas, though multi-region active/active clustering is unverified.
- **Assessment Coverage & Egress Boundaries**: Live scope-gated checks run for HTTP/TLS headers, exposure paths, same-origin crawl, OpenAPI discovery, authz differentials, SSRF/redirect surface inspection, CORS/cookie/canary encoding validation, mobile well-known deep-link files, runtime/cloud config exposures, and TCP connect/banner. When the header probe sees a Vercel, Cloudflare, or AWS WAF challenge, the job returns `challenge_blocked`, skips the remaining adapters, and records no header findings from the challenge page. External binaries (`nmap`, `nuclei`, `nikto`, `sqlmap`) are disabled by default and run only when installed and `ISHASTRA_EXTERNAL_SCANNERS` is set to `1` (`true`/`on`/`yes`), pinned to `-n` (`nmap`) or routed through the scoped egress proxy with redirects disabled (`nuclei -dr`, `sqlmap --ignore-redirects`). For OS-level containment of arbitrary non-proxy native sockets, operators must apply Linux network namespaces or `scripts/egress-firewall.sh` (`CAP_NET_ADMIN`). OOB SSRF callbacks, APK/IPA binary manifest parsing, and AWS/Azure/GCP IAM API reviews still require external tooling or cloud credentials.
- **TLS Termination**: Terminate TLS at the ingress/reverse proxy (see `examples/Caddyfile`) or Cloud Run proxy and pass HTTP traffic to port `3000`.
