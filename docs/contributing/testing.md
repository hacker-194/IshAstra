# Testing Guide

IshAstra uses Node.js's built-in test runner (`node --test`) for unit, security, and HTTP integration testing with zero extra test framework dependencies.

## Running the Test Suite

```bash
# Run all unit + HTTP integration suites
npm test

# Run syntax + TypeScript checks + test build
npm run lint
npm run build

# Run the live example walkthrough against a running server
npm run demo
```

## Test Coverage Breakdown (`tests/`)

| File | Coverage |
|---|---|
| `tests/ha_core.test.js` | Core Scope Gate wildcards/ports, SSRF DNS/metadata blocking, canonical JSON PostgreSQL audit chain tamper detection, sliding-window rate limiter, `20/20` compliance verifier, Trust Passport & Roll-Call HMAC verification |
| `tests/scope_gate.test.js` | Case-insensitive hostnames, trailing dot normalization, IPv6 bracket hosts, unsupported protocol/port denial, `exclude` precedence over wildcards, `loadScopeFromFile()` validation and fail-closed missing files |
| `tests/adapters.test.js` | `PROFILES` / `PROFILE_TIME_BUDGETS` registry integrity, honest reporting when external scanner binaries (`nmap`, `nuclei`, `nikto`, `sqlmap`) are absent, `synthesizeRawFindings()` branches, SARIF 2.1.0 & CI gate threshold outputs |
| `tests/permissions_security.test.js` | RBAC rank hierarchy, anti-escalation role rules, plan tier gating, tenant ownership isolation, RFC 6238 TOTP & single-use `scrypt` recovery codes, offline HMAC license tamper detection, SIEM NDJSON/CEF escaping |
| `tests/api_integration.test.js` | Spawns live `tsx server.js` and verifies unauthenticated `401` enforcement, out-of-scope `403`, `/api/assess` SARIF + CI summary, `/api/audit/export` (`ndjson` and `cef`), `/api/audit/verify`, and RBAC `403` escalation blocking |

## End-to-End CI Smoke Verification

CI (`.github/workflows/ci.yml`) additionally executes a full HTTP smoke test against a live server checking security headers, sanitized `X-Request-ID`, clean JSON `400` error formatting, Trust Passport creation/privacy/probe SSRF blocking, emergency roll-call dossier signing, Safe-Harbor permit kill-switch revocation, and atomic workspace reset.

## Writing New Tests

```js
import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateAdapterRuns, buildSarifReport } from '../lib/adapters.js';

test('example adapter evaluation records coverage honestly', () => {
  const result = evaluateAdapterRuns('quick-evidence', { availableBins: new Set() });
  assert.equal(result.partial, false);
  const sarif = buildSarifReport({ id: 'job_demo', findings: [] });
  assert.equal(sarif.version, '2.1.0');
});
```
