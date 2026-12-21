# Architecture Overview

IshAstra (`4.0.2`) is built on **Node.js 22**, **Express 5**, **Drizzle ORM + PostgreSQL**, and **Firebase Admin Authentication**, with a bilingual **English / नेपाली (`इशअस्त्र`)** frontend (`public/`).

```text
Browser SPA / CI Client
  │ Firebase ID Token or Bearer API Key (+ optional X-MFA-Code)
  ▼
Express 5 API (server.js :3000)
  ├──► Auth & RBAC Guard (src/lib/firebase-admin.ts, lib/permissions.js, lib/mfa.js)
  ├──► Default-Deny Scope Gate (lib/scope_gate.js) ──► Adapters & SARIF (lib/adapters.js)
  ├──► SSRF Guard (lib/ssrf_guard.js) ──► Safe Probes & Webhooks
  ├──► Compliance & Trust Network (lib/compliance.js, lib/trust_network.js, lib/licensing.js)
  └──► Hash-Chained Audit Log (lib/audit_chain.js) ──► SIEM Export (NDJSON / CEF)
                                          │
                                          ▼
                       PostgreSQL / Cloud SQL (src/db/*)
                       (or In-Memory Preview Fallback)
```

## Components

- **REST API (`server.js`)**: Security headers, sanitized `X-Request-ID`, clean stack-free JSON errors, rate limiting (`lib/rate_limit.js`), signed evidence generation, and graceful shutdown.
- **Scope Gate (`lib/scope_gate.js`)**: Default-deny URL, host wildcard/exclusion, and `allowed_ports` checks before assessments run (`403` + audited `scope_gate_denied` on violations).
- **Persistence (`src/db/`)**: Drizzle ORM parameterized store backed by PostgreSQL (`users`, `workspace_state`, `workspace_records`, `audit_entries`, `revoked_permit_ids`), falling back cleanly to in-memory preview storage if `SQL_*` vars are unset.
- **Audit & SIEM (`lib/audit_chain.js`)**: Canonical JSON hash-chained entries verifiable via `GET /api/audit/verify` and streamable as NDJSON or CEF via `GET /api/audit/export`.

See [ARCHITECTURE.md](../../ARCHITECTURE.md) and [CLAIMS.md](../../CLAIMS.md) for the complete module table and verification boundaries.
