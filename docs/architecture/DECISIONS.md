# Architecture Decisions and Risk Register

This register records the active architecture decisions and documented operational boundaries for **IshAstra v4.0.2 (Node.js 22 / Express 5 / PostgreSQL / Firebase)**.

## Active Component Status

| Layer | Implementation | Status | Enforcement Point |
|---|---|---|---|
| **API & Security Headers** | `server.js` | Active | Express 5 on port `3000`, sanitized `X-Request-ID`, `no-store` APIs, graceful shutdown |
| **Default-Deny Scope Gate** | `lib/scope_gate.js` | Active | Checked before every assessment in `POST /api/assess` and `POST /api/scope/check` |
| **SSRF Destination Guard** | `lib/ssrf_guard.js` | Active | Checked on webhook/integration URLs and Trust Passport probes (`redirect: 'manual'`) |
| **RBAC & Tenant Isolation** | `lib/permissions.js` | Active | Enforced on org memberships, team updates, and tenant-scoped records |
| **Adapters & SARIF / CI Gate** | `lib/adapters.js` | Active | Evaluates profile budgets, unavailable external binaries (`partial: true`), SARIF 2.1.0 |
| **Hash-Chained Audit & SIEM** | `lib/audit_chain.js` | Active | Canonical JSON hash chaining + `/api/audit/verify` + `/api/audit/export` (NDJSON/CEF) |
| **Persistence** | `src/db/*` (Drizzle ORM) | Active | `pg.Pool` (`SQL_POOL_MAX`, default 20) for PostgreSQL / Cloud SQL with clean in-memory preview fallback |

## Key Decisions

### ADR-001: Single Unified Node.js 22 Runtime
Running Express 5, TypeScript DB modules (`tsx`), domain libraries (`lib/*.js`), and vanilla SPA assets under one Node.js 22 runtime eliminates multi-runtime build drift and allows zero-dependency `node --test` unit and integration testing.

### ADR-002: Default-Deny Scope & Honest Adapter Coverage
`checkScopeGate()` blocks unapproved destinations (`403`) before work starts, and `evaluateAdapterRuns()` reports unavailable host scanner binaries (`nmap`, `nuclei`, `nikto`, `sqlmap`) as `unavailable` with `partial: true` rather than fabricating clean scan verdicts.

### ADR-003: Purpose-Separated HMAC Signing Keys
Audit chains (`ISHASTRA_AUDIT_HMAC_KEY`), evidence bundles (`ISHASTRA_BUNDLE_SECRET`), licenses (`ISHASTRA_LICENSE_SECRET`), and Trust Passports / Roll-Call dossiers / Permits (`ISHASTRA_PASSPORT_SECRET`) use isolated secrets so compromise or rotation of one boundary does not weaken another.

## Risk Register

| Risk | Severity | Current Mitigation | Planned Next Step |
|---|---|---|---|
| Single-writer Node.js cache topology | Medium | Documented single-host PostgreSQL baseline (`replicas: 1`) | Multi-instance cache & queue coordination (`ROADMAP.md`) |
| No independent external audit / SOC 2 yet | High (Regulated GA) | Automated `node:test`, CI smoke tests, CodeQL, Trivy, `CLAIMS.md` disclosures | Independent penetration test prior to enterprise GA |
| Optional external binaries absent in minimal containers | Low | Explicit `unavailable` + `partial: true` reporting | Isolated worker runner profiles in future releases |
| Merchant billing webhook settlement manual | Low | Order catalog + offline signed `ISHA.*` licensing live | Operator-configured eSewa / Khalti / ConnectIPS settlement adapters |
