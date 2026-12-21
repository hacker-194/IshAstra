## Description

<!-- Describe what this change does and why -->

## Type of Change

- [ ] Bug fix
- [ ] New feature
- [ ] Breaking change
- [ ] Documentation update
- [ ] Refactoring
- [ ] Performance improvement
- [ ] Test improvement
- [ ] CI/CD or release workflow change

## Component(s) Affected

- [ ] API & Scope Gate (`server.js`, `scope.example.json`)
- [ ] Assessment Adapters & SARIF (`lib/adapters.js`)
- [ ] RBAC & Tenant Permissions (`lib/permissions.js`)
- [ ] Compliance Engine (`lib/compliance.js`)
- [ ] Security Modules (`lib/mfa.js`, `lib/audit_chain.js`, `lib/ssrf_guard.js`, `lib/rate_limit.js`, `lib/licensing.js`, `lib/trust_network.js`)
- [ ] PostgreSQL Schema & Store (`src/db/`, `src/lib/firebase-admin.ts`)
- [ ] Bilingual SPA Frontend (`public/`)
- [ ] Runnable Examples (`examples/`)
- [ ] Automated Tests (`tests/`)
- [ ] Documentation (`docs/`, root `*.md`)
- [ ] Containers & Workflows (`Dockerfile`, `docker-compose.yml`, `.github/`)

## Verification

- [ ] `npm run lint` passes
- [ ] `npm run build` passes
- [ ] `npm test` passes (`node --test tests/*.test.js`)
- [ ] If API or example behavior changed, `npm run demo` passes
- [ ] Manual browser check done for UI changes (EN & नेपाली, light & dark, desktop & mobile)

## Checklist

- [ ] Commits signed off for the DCO (`git commit -s`)
- [ ] No secrets, `.env` files, or credentials committed
- [ ] Dynamic HTML strings in `public/app.js` pass through `escapeHtml()`
- [ ] Zero disallowed browser dialog calls (`window.alert`, `window.confirm`, `window.prompt`, `window.open`)
- [ ] `CHANGELOG.md` and `CLAIMS.md` / `docs/` updated if user-facing behavior changed
- [ ] Security review considered (Scope Gate default-deny, SSRF guard, RBAC bounds, redaction)

## Related Issues

Fixes #<!-- issue number -->