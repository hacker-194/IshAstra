# Enforcement Matrix

This document summarizes how IshAstra enforces scope boundaries, SSRF protections, and external scanner binary reporting in v4.0.2 (`server.js`, `lib/scope_gate.js`, `lib/ssrf_guard.js`, `lib/adapters.js`).

## Request & Outbound Control Matrix

| Path / Adapter | Boundary Mechanism | Missing / Out-of-Scope Behavior |
|---|---|---|
| `POST /api/assess` & `POST /api/scope/check` | `checkScopeGate()` (`lib/scope_gate.js`) | Fails closed with HTTP `403` and logs `scope_gate_denied` to hash-chained audit trail |
| `ishastra-http`, `ishastra-git-exposure`, `ishastra-openapi`, `ishastra-crawl`, `ishastra-authz`, `ishastra-ssrf-oob`, `ishastra-dynamic-validation`, `ishastra-tcp` | In-process baseline checks gated by `checkScopeGate()` | Skipped/blocked before execution if scope denies target |
| `nmap`, `nuclei`, `nikto`, `sqlmap` | `evaluateAdapterRuns()` checks binary availability in `PATH` (`lib/adapters.js`) | Marked `status: 'unavailable'` with `partial: true` when binary is absent (never reported clean) |
| Webhook & Integration URLs (Jira, GitHub, GitLab, Slack) | `validateExternalUrl()` (`lib/ssrf_guard.js`) | Blocks non-HTTP(S), loopback, private, CGNAT, ULA, link-local, and `169.254.169.254` metadata IPs |
| Trust Passport Live Header Probe (`POST /api/passports/:id/probe`) | `validateExternalUrl()` + `runSafeHeaderProbe()` | Resolves DNS, rejects private/special-use IPs, disables redirects (`redirect: 'manual'`) |

## Automated Verification Coverage

- Scope Gate rules & exclusions: `tests/scope_gate.test.js` & `tests/ha_core.test.js`
- SSRF metadata/private IP blocking: `tests/ha_core.test.js` & `.github/workflows/ci.yml`
- External scanner unavailable reporting & SARIF/CI gates: `tests/adapters.test.js`
- Live Express API enforcement (`401` / `403` / RBAC): `tests/api_integration.test.js`