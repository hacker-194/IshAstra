# Scope Gate Architecture

The Scope Gate (`lib/scope_gate.js`) sits in front of `POST /api/assess` and `POST /api/scope/check` inside `server.js` so no assessment job is created or dispatched against an unauthorized target.

## Execution Path

1. Requests arrive at `server.js`, passing authentication and rate-limiting middleware (`lib/rate_limit.js`).
2. `checkScopeGate(target, activeScope)` validates URL syntax, protocol (`http:` / `https:`), port range, `exclude` rules, `include` exact/wildcard hosts, and `allowed_ports`.
3. Denied requests immediately emit a `scope_gate_denied` event to `audit_entries` (`lib/audit_chain.js`) and return HTTP `403`.
4. Allowed requests proceed to adapter evaluation (`lib/adapters.js`) and persist the assessment job and findings in PostgreSQL (`src/db/store.ts`).

## Related Protections

- Outbound platform HTTP calls (webhooks and vendor header probes) additionally enforce `validateExternalUrl()` and `runSafeHeaderProbe()` in `lib/ssrf_guard.js` (DNS resolution + private/metadata IP blocking + redirect refusal).
- Verified unit & integration tests live in `tests/scope_gate.test.js`, `tests/ha_core.test.js`, and `tests/api_integration.test.js`.
