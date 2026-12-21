# Code Style Guide

IshAstra targets **Node.js 22+ ESM** (`"type": "module"` in `package.json`) for the backend/domain modules and **TypeScript** (`src/db/`, `src/lib/`), paired with vanilla ES modules and Swiss-security design tokens on the frontend (`public/`).

## Verification Commands

```bash
npm run lint
npm run build
npm test
```

## Backend & Domain Modules (`server.js`, `lib/*.js`, `src/**/*.ts`)

- Keep modules small, pure, and testable without starting an HTTP listener (`lib/adapters.js`, `lib/permissions.js`, `lib/scope_gate.js`).
- Validate every untrusted input at route boundaries and fail closed on scope, SSRF, RBAC, and signature checks.
- Return sanitized JSON errors (`{ detail, code }`) without raw stack traces or database internals.
- Use parameterized Drizzle ORM queries (`src/db/store.ts`) — never concatenate raw SQL.
- Avoid blocking calls on request hot paths and pass explicit timeouts on external HTTP requests (`AbortSignal.timeout()`).

## Frontend SPA (`public/`)

- **Zero unsafe browser dialogs**: Never call `window.alert`, `window.confirm`, `window.prompt`, or `window.open`; render accessible inline UI or modals instead.
- **XSS safety**: Escape every user- or backend-sourced string rendered into HTML templates using `escapeHtml()`.
- **Design tokens & layout**: Keep colors, spacing, and typography inside `public/design-tokens.css` and `public/styles.css` rather than inline styles, and update both `I18N.ui.en` and `I18N.ui.ne` when adding UI strings.
- **Token hygiene**: Never store Firebase ID tokens or API keys in `localStorage` or `sessionStorage`.

## Naming & Conventions

| Item | Convention | Example |
|---|---|---|
| Files / Modules | `snake_case` in `lib/`, `kebab-case` in `src/lib/` | `lib/scope_gate.js` |
| Functions & variables | `camelCase` | `checkScopeGate`, `buildSarifReport` |
| Constants | `UPPER_SNAKE_CASE` | `ADAPTER_LIST`, `ORG_ROLE_RANK` |
| Test files | `*.test.js` in `tests/` using `node:test` | `tests/scope_gate.test.js` |
