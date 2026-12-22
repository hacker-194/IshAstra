# Reliability & Known Runtime Limits

This page summarizes verified behavioral guarantees and documented scaling limits for **IshAstra v4.0.2 (Node.js 22 / Express 5 / PostgreSQL)**.

## Verified Guarantees (`npm test`)

Running `npm test` (`node --test tests/*.test.js`) validates:

- **Default-Deny Scope Gate (`tests/scope_gate.test.js`, `tests/ha_core.test.js`)**: Host normalization, wildcard subdomain limits, `exclude` precedence, protocol/port gating, and missing-scope fail-closed behavior.
- **SSRF Protection (`tests/ha_core.test.js`)**: Private IPv4/IPv6, loopback, numeric IP forms, and cloud metadata (`169.254.169.254`) rejection prior to outbound fetch.
- **Adapter Coverage Honesty (`tests/adapters.test.js`)**: Missing external scanner binaries (`nmap`, `nuclei`, `nikto`, `sqlmap`) always report `unavailable` with `partial: true`—never clean.
- **Audit Chain Integrity & SIEM Export (`tests/ha_core.test.js`, `tests/permissions_security.test.js`)**: Canonical JSON hashing survives PostgreSQL JSONB key reordering, detects tampering, and escapes NDJSON/CEF telemetry streams cleanly.
- **RBAC, MFA & HTTP API Enforcement (`tests/permissions_security.test.js`, `tests/api_integration.test.js`)**: Enforces unauthenticated `401`, out-of-scope `403`, anti-escalation RBAC `403`, TOTP & `scrypt` single-use recovery codes, and offline HMAC license tamper detection.

## Health & Readiness Probes

- `GET /api/health` — Fast process liveness (`200 OK`, version & uptime).
- `GET /api/ready` — Readiness verifying database hydration (`postgresql` or `memory`) and audit chain verification (`audit_chain: true`).

## Operational Limits (Honest Disclosures)

- **Single-writer Node.js topology**: `pg.Pool` (`SQL_POOL_MAX`, default 20) hydrates state in memory per server instance; run one writer process behind TLS termination.
- **Optional external scanners**: Host scanner binaries are not bundled in the default `node:22-alpine` image and require operator deployment if desired.
- **No chaos/load SLA claimed**: No automated 100-VU distributed soak or active/active database failover benchmark is claimed on v4.0.2; test backups (`pg_dump` / `pg_restore`) on staging prior to go-live.
