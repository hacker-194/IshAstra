# IshAstra Architecture

IshAstra is an **authorization-first security assessment, audit-evidence, and supply-chain readiness platform** that enforces default-deny scope gates, records tamper-evident audit chains in PostgreSQL, and exports regulatory compliance packs, Trust Passports, emergency roll-call dossiers, and Safe-Harbor testing permits.

## Active Runtime Architecture (Node.js 22 / Express 5 / PostgreSQL)

| Layer | Files | Responsibility |
|---|---|---|
| **API Server & Scope Gate** | `server.js`, `scope.example.json` | Express 5 REST API on port `3000`, default-deny Scope Gate enforcement, SSRF destination validator, security headers (CSP, `X-Frame-Options`, `Permissions-Policy`, `COOP`, `nosniff`, `Referrer-Policy`, HSTS on HTTPS, `no-store` on APIs), sanitized `X-Request-ID`, clean JSON errors, lazy DB hydration, and graceful `SIGTERM`/`SIGINT` shutdown. |
| **Database & Persistence** | `src/db/schema.ts`, `src/db/index.ts`, `src/db/store.ts`, `src/db/drizzle.config.ts` | Drizzle ORM backed by `pg.Pool` (`SQL_HOST`, `SQL_DB_NAME`, `SQL_USER`, `SQL_PASSWORD`). Persists `users`, `workspace_state`, `workspace_records`, `audit_entries`, and `revoked_permit_ids` with parameterized queries and sanitized error handling. Falls back automatically to clean in-memory storage if `SQL_*` vars are omitted. |
| **Identity, Tenant Isolation & MFA** | `src/lib/firebase-admin.ts`, `public/auth.js`, `lib/mfa.js`, `lib/permissions.js`, `firebase-config.json` | Firebase Admin ID token verification (tokens never stored in browser storage), SHA-256-hashed Bearer API keys, per-workspace RFC 6238 TOTP MFA with `scrypt`-hashed recovery codes, and workspace-scoped record access with admin-only platform routes. Unknown Firebase users map to personal non-admin workspaces; admin mapping needs `ISHASTRA_ADMIN_EMAILS` or workspace owner-email match. |
| **Compliance Engine** | `lib/compliance.js` | Source-aligned NTA Byelaw 2077 (clauses 31, 49, 53–56), NRB CRG 2023 (§§141, 145–147, 155–156, 159), NCSP 2023, and 7 regional Asian frameworks plus automated `20/20` accuracy & brand-hygiene verifier. |
| **Trust Network & Permits** | `lib/trust_network.js` | Trust Passport (`PASSPORT.*`) due-care scoring/signing, SSRF-blocked safe header probes, 6-Hour Emergency Roll-Call (`ATTEST.*`) coordination, regulator dossier exports, and Safe-Harbor Digital Testing Permits (`PERMIT.*`) with persisted kill-switch revocation. |
| **Licensing & Commercial** | `lib/licensing.js` | Commercial tiers (NPR/USD), offline HMAC license key generation/verification, and payment order workflow. |
| **Web Frontend** | `public/index.html`, `public/app.js`, `public/auth.js`, `public/styles.css`, `public/design-tokens.css` | Bilingual English / नेपाली (`इशअस्त्र`) SPA with warm editorial CSS tokens and print-ready Trust Passport certificate mode. |

## System Data Flow

```mermaid
flowchart TD
    Client["👤 Client (Browser SPA / CI Runner)"] --> Edge["🛡️ Edge Gateway (:3000)<br/>(CSP · HSTS · Rate Limiter · Firebase/API Key Auth · TOTP MFA)"]
    Edge --> Hydrate["🔄 DB State Sync<br/>ensureDbHydrated()"]
    Hydrate --> Gate{"⚖️ Scope Gate<br/>checkScopeGate()"}
    
    Gate -->|"❌ Rejected"| AuditDeny["⛓️ Log Audit: scope_gate_denied<br/>Return HTTP 403 Forbidden"]
    Gate -->|"✅ Authorized"| SSRF["🔒 SSRF Guard<br/>DNS Lookup ➔ Validate Public IP ➔ Pin Socket"]
    
    SSRF --> Probe["⚡ Live Inspection Suite<br/>(HTTP/TLS Probes · Headers · OpenAPI · Crawl · TCP)"]
    Probe --> Synthesis["📋 Compliance & SARIF Synthesis<br/>(NTA 2077 · NRB CRG 2023 · NCSP)"]
    
    Synthesis --> Persist["💾 PostgreSQL Persistence (Drizzle ORM)<br/>(Jobs · Findings · Workspaces · Cluster Rev)"]
    Synthesis --> AuditLedger["⛓️ Hash-Chained Audit Ledger<br/>(prev_hash ➔ chain_hash)"]
```

## Database Schema (`src/db/schema.ts`)

| Table | Purpose |
|---|---|
| `users` | Authenticated operator identities (`uid`, `email`, `display_name`, `role`, timestamps). |
| `workspace_state` | Key/value JSONB singletons (`platform_settings`, legacy admin `mfa_state`, `active_scope`). |
| `workspace_records` | Collections keyed by `(collection, record_id)` for tenants, per-workspace MFA states, API keys (hashed secrets), policies, organizations, teams, memberships, jobs, assets, findings, evidence bundles, PTaaS reviews, partners, licenses, orders, integrations, passports, roll-calls, and permits. |
| `audit_entries` | Hash-chained audit log (`seq`, `entry_id`, `event`, `target`, `tenant_id`, `actor_uid`, `prev_hash`, `chain_hash`, JSONB `payload`). |
| `revoked_permit_ids` | Persistent kill-switch revocation registry for `PERMIT.*` tokens. |

## Security Boundaries & Design Guarantees

1. **Authorization Before Assessment (`checkScopeGate`)**: Every assessment target is normalized and matched against explicit `exclude` patterns, `include` patterns (exact or `*.domain`), and `allowed_ports` in the caller workspace's scope document (`scopes` collection per workspace; admin workspace scope in `active_scope`). Unauthorized targets receive HTTP `403` and emit an audited `scope_gate_denied` record.
2. **SSRF Guard (`validateExternalUrl` & `runSafeHeaderProbe`)**: Webhook endpoints and Trust Passport header probes permit only `http:`/`https:`, reject loopback, RFC 1918, carrier-grade NAT (`100.64.0.0/10`), IPv6 ULA/link-local, numeric IPs, and cloud metadata (`169.254.169.254`), validate all resolved DNS addresses, and then connect using the validated IP with a pinned `lookup` (no second DNS resolution) and no redirect following.
3. **Token, Secret Hygiene & Tenant Isolation**:
   - Browser clients obtain short-lived Firebase ID tokens on demand via `getFreshIdToken()` and never persist auth tokens in browser storage.
   - Issued API keys are stored as SHA-256 hashes; the raw secret is returned once. Legacy plaintext keys are migrated on first successful use. Integration secrets are masked on read (`secret_configured: true`).
   - Jobs, findings, assets, policies, scopes, Trust Passports, roll-calls, permits, evidence bundles, PTaaS reviews, API keys, orders, and audit reads are filtered to the caller's workspace (admin workspace sees all). Platform settings, tenants, integrations, partners, license keys, and workspace reset are admin-only.
   - Workspace tiers map to plan entitlements: `standard`+ for compliance pack export, roll-calls, permits, and integrations; `pro`+ for PTaaS reviews; `enterprise`+ for white-label partners. Assessment creation enforces `max_targets` per tier with HTTP `402`.
   - Database errors are logged server-side and returned to API callers only as generic non-leaky HTTP messages.
4. **Tamper-Evident Audit & Signed Artifacts**:
   - Every audit entry links `prev_hash` → `chain_hash` using SHA-256 or HMAC-SHA256 (`ISHASTRA_AUDIT_HMAC_KEY`), verifiable via `GET /api/audit/verify`.
   - Evidence bundles, Trust Passports (`PASSPORT.*`), Emergency Roll-Call attestations (`ATTEST.*`), Safe-Harbor Permits (`PERMIT.*`), and offline licenses are HMAC-signed with separate purpose-scoped keys.

## Deployment Constraints

- **Database Topology**: Designed for single-host PostgreSQL / Cloud SQL (`SQL_POOL_MAX`, default 20 pool connections). Multi-writer horizontal scaling across separate in-memory caches is not supported yet; run a single authoritative app writer behind your TLS reverse proxy.
- **Assessment Coverage Is Honest, Not Broad**: Live scope-gated checks run for HTTP/TLS headers, exposure paths, same-origin crawl, OpenAPI discovery, and TCP connect/banner. External binaries (`nmap`, `nuclei`, `nikto`, `sqlmap`) run only when installed and `ISHASTRA_EXTERNAL_SCANNERS` is not `0`, with fixed arguments and per-adapter time budgets. Unimplemented adapters (`authz`, `ssrf-oob`, `dynamic-validation`, `mobile`, `cloud-config`) report `unavailable`; jobs with any missing check are marked `partial` and never clean.
- **TLS Termination**: Terminate TLS at the ingress/reverse proxy or Cloud Run proxy and pass HTTP traffic to port `3000`.
