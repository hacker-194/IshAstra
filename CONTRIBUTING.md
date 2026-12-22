# Contributing to IshAstra

IshAstra is an authorization-first security assessment platform. All contributions must preserve the **default-deny Scope Gate**, **SSRF guard**, and **honest reporting** boundaries.

## License & Developer Certificate of Origin (DCO)

IshAstra is open source under the **Apache License 2.0** ([LICENSE](LICENSE)). Every commit must include a `Signed-off-by` trailer certifying the [DCO](DCO) v1.1:

```bash
git commit -s
```

Pull requests without DCO sign-off are rejected by CI.

## Development Setup

Requirements: **Node.js 22** (or 20+), `npm`, and optionally PostgreSQL 15+ (or Cloud SQL Proxy).

```bash
git clone https://github.com/hacker-194/IshAstra.git
cd IshAstra
cp .env.example .env
npm install
```

### Run Locally

1. **In-Memory Preview Mode** (leave `SQL_*` and `ISHASTRA_API_KEY` empty in `.env`):
   ```bash
   npm start
   ```
   Opens on `http://127.0.0.1:3000`.

2. **PostgreSQL + Auth Mode**:
   Set `SQL_HOST`, `SQL_DB_NAME`, `SQL_USER`, `SQL_PASSWORD`, `SQL_ADMIN_USER`, and `SQL_ADMIN_PASSWORD` in `.env`, then push the Drizzle schema:
   ```bash
   npx drizzle-kit push --config=src/db/drizzle.config.ts --force
   npm start
   ```

## Code Quality & Hygiene Gates

Run before opening a pull request:

```bash
npm run lint
npm test
npm run demo:pilot
npm run preflight   # when PostgreSQL and .env are configured
npm run demo        # against a running local server
```

CI (`.github/workflows/ci.yml`) also verifies:
- No committed `.env`, `.db`, `.sqlite`, or `.pem`/`.key` secrets
- Zero legacy branding (`strix`, `स्ट्रिक्स`, outdated `byelaw 2078` outside explicit notes, `Ishastra` casing)
- Zero forbidden browser dialog APIs (`window.alert`, `window.confirm`, `window.prompt`, `window.open`)
- Passing end-to-end API smoke tests (security headers, `20/20` compliance checks, Trust Passports, SSRF blocking, emergency roll-call dossiers, Safe-Harbor permit revocation, workspace reset, and audit chain integrity)

## Architecture & Security Standards

### Never
- Bypass `checkScopeGate()`, `withScopedNetworkPolicy()`, or the scoped egress proxy before opening outbound connections
- Fetch user-supplied URLs without `validateExternalUrl()` and DNS private-IP validation (`runSafeHeaderProbe()` / `runSafeHttpGet()`)
- Report `ok` or `completed` when zero probes could reach the target (return `unreachable`)
- Construct raw SQL strings or use `DATABASE_URL` instead of parameterized Drizzle queries (`src/db/store.ts`)
- Store auth tokens or API keys in `localStorage` / `sessionStorage` or expose secrets in API responses
- Add `window.alert`, `window.confirm`, `window.prompt`, or `window.open` in frontend code

### Always
- Use `escapeHtml()` before inserting dynamic strings into HTML templates in `public/app.js`
- Route frontend layout styling through `public/styles.css` and `public/design-tokens.css` (no inline style clutter)
- Keep compliance rules, citations, and sample data disclosures accurate and verifiable (`npm run lint`, `/api/compliance/verify`)
- Return structured JSON errors without stack traces (`status` + `detail`)

## Key Files Reference

| Area | Files |
|---|---|
| Express API, CLI & Scope Gate | `server.js`, `bin/ishastra.mjs`, `lib/scope_gate.js`, `lib/config.js`, `scope.example.json` |
| Network Egress, SSRF & Scanner | `lib/ssrf_guard.js`, `lib/egress_proxy.js`, `lib/network_guard.js`, `lib/network_guard_preload.mjs`, `lib/scanner.js` |
| Adapters, Job Queue & RBAC | `lib/adapters.js`, `lib/job_queue.js`, `lib/permissions.js` |
| Compliance & Signed Reports | `lib/compliance.js`, `lib/executive_report.js` |
| TOTP MFA, Rate Limits & SIEM Audit | `lib/mfa.js`, `lib/rate_limit.js`, `lib/audit_chain.js` |
| Licensing & Trust Network | `lib/licensing.js`, `lib/trust_network.js` |
| PostgreSQL Schema & Store | `src/db/schema.ts`, `src/db/index.ts`, `src/db/store.ts`, `src/db/drizzle.config.ts` |
| Firebase Auth Integration | `src/lib/firebase-admin.ts`, `public/auth.js`, `firebase-config.json`, `firebase-applet-config.json` |
| Bilingual SPA Frontend | `public/index.html`, `public/app.js`, `public/executive-report.js`, `public/styles.css`, `public/design-tokens.css` |
| Ops Scripts, Examples & Tests | `scripts/`, `examples/`, `tests/` |
| Container & CI/Release Workflows | `Dockerfile`, `docker-compose.yml`, `.github/workflows/` |

## Looking for a Starter Task?

Review [GOVERNANCE.md](GOVERNANCE.md) for maintainer paths and open issues on GitHub.

## Pull Request Checklist

1. Fork repository and create a topic branch from `main`.
2. Commit with `git commit -s` (`Signed-off-by`).
3. Ensure `npm run lint` and `npm test` succeed cleanly.
4. Keep changes focused and update relevant documentation (`README.md`, `CLAIMS.md`, `CHANGELOG.md`) when behavior changes.