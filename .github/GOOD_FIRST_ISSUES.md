# Good First Issues

Self-contained starter tasks for new contributors, each scoped under a day with clear acceptance criteria and local verification via `npm test`. See [CONTRIBUTING.md](../CONTRIBUTING.md) and [GOVERNANCE.md](../GOVERNANCE.md) before opening a pull request.

---

### 1. Webhook Signing Example & Integration Test

`docs/api/webhooks.md` documents the `X-Ishastra-Signature` HMAC-SHA256 verification flow in Node.js, but there is no standalone verification example under `examples/scripts/`.

- **Files:** new `examples/scripts/verify-webhook.mjs`, `examples/README.md`
- **Done when:** running the script verifies a sample webhook payload against `X-Ishastra-Signature`, rejects a tampered body with exit code `1`, and is covered by a `node:test` case.

### 2. Splunk / Elastic SIEM Mapping Preset

`GET /api/audit/export` emits NDJSON and CEF audit streams. Add a documented Elastic Common Schema (ECS) mapping template under `examples/siem/`.

- **Files:** `examples/siem/ecs-mapping.json`, `examples/README.md`
- **Done when:** fields emitted by `formatAuditAsNdjson()` (`timestamp`, `event`, `actor`, `target`, `chain_hash`) map cleanly in the JSON index template and pass JSON syntax checks.

### 3. Additional Scope Gate Edge-Case Unit Tests

Expand `tests/scope_gate.test.js` to cover CIDR IPv4 ranges combined with wildcard exclusions and multi-port authorization lists.

- **Files:** `tests/scope_gate.test.js`
- **Done when:** `npm test` verifies CIDR host matching, `exclude` precedence over wildcard includes, and rejected non-integer ports.

### 4. Nepali Translation Parity Check in `npm run lint`

Ensure every key in `I18N.ui.en` inside `public/app.js` also exists in `I18N.ui.ne` so the bilingual switcher never falls back unexpectedly.

- **Files:** `package.json` or `tests/i18n.test.js`
- **Done when:** `npm test` asserts 100% key parity between `I18N.ui.en` and `I18N.ui.ne`.

### 5. Devcontainer for One-Click Node.js 22 + PostgreSQL Setup

Provide a `.devcontainer/devcontainer.json` so contributors can open the workspace with Node.js 22 and PostgreSQL ready.

- **Files:** new `.devcontainer/devcontainer.json`
- **Done when:** opening the workspace installs dependencies cleanly and runs `npm test` out of the box.

### 6. Custom Dark-Mode High-Contrast Token Check

Audit `public/design-tokens.css` contrast ratios for muted badge and secondary border tokens in `[data-theme="dark"]` against WCAG AA (`>= 4.5:1`).

- **Files:** `public/design-tokens.css`
- **Done when:** all badge text/background pairs meet AA contrast without altering the Obsidian Dark surface palette.

### 7. Additional Regional Example Scopes

Expand `examples/scopes/` with annotated sample scopes for Singapore MAS TRM and India RBI/CERT-In engagements.

- **Files:** new `examples/scopes/mas-trm.scope.json`, `examples/README.md`
- **Done when:** `loadScopeFromFile()` validates each example scope in `tests/scope_gate.test.js`.

### 8. License Expiration Helper Test Coverage

Add explicit edge-case unit assertions for clock skew and plan capability flags (`ptaas_workflow`, `asia_compliance_packs`) in `tests/permissions_security.test.js`.

- **Files:** `tests/permissions_security.test.js`
- **Done when:** `npm test` covers every plan tier in `COMMERCIAL_PLANS` without regressions.
