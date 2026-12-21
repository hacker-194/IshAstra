# Threat Model

This document outlines IshAstra's assets, trust boundaries, implemented controls, and documented residual risks for v4.0.2 (**Node.js 22 / Express 5 / PostgreSQL / Firebase**).

## Assets Protected

| Asset | Sensitivity & Impact |
|---|---|
| Active Scope (`active_scope`) | Defines what targets may be assessed; tampering would allow unauthorized scanning. |
| Tenant Records & Findings (`workspace_records`) | Contains vulnerability details, client names, and vendor assessments. |
| Audit Hash Chain (`audit_entries`) | Proves chronological authorization denials, assessments, and revocations. |
| Signing Keys & Credentials | HMAC secrets, Bearer API keys, TOTP MFA secrets, and integration tokens. |

## Trust Boundaries

1. **Client / Browser → Express 5 API (`server.js`)**: Protected by Firebase Google Sign-In ID-token verification (`src/lib/firebase-admin.ts`), timing-safe Bearer API key checks, optional RFC 6238 TOTP MFA (`lib/mfa.js`), sliding-window rate limiting (`lib/rate_limit.js`), and security response headers.
2. **API Route → Default-Deny Scope Gate (`lib/scope_gate.js`)**: Every assessment target is normalized and checked against `exclude`, `include`, and `allowed_ports` before execution (`403` + `scope_gate_denied` on violation).
3. **API Process → External URLs (`lib/ssrf_guard.js`)**: Integration webhooks and Trust Passport live header probes enforce `http:`/`https:`, resolve DNS prior to connection, reject loopback/RFC 1918/CGNAT/link-local/`169.254.169.254` metadata IPs, and disable HTTP redirects.
4. **Organization Tenants & Roles (`lib/permissions.js`)**: Non-admin callers cannot view other tenants' records or escalate membership roles (`org_admin`, `team_lead`, `team_member`, `viewer`).

## Mitigations Verified in Code (`npm test`)

- **Out-of-scope assessment attempts**: Blocked with HTTP `403` (`tests/scope_gate.test.js`, `tests/api_integration.test.js`).
- **SSRF / Cloud metadata IP probing**: Blocked prior to socket connect (`tests/ha_core.test.js`, CI smoke test).
- **XSS in SPA**: Dynamic strings pass through `escapeHtml()` in `public/app.js`; zero `window.alert`/`open` dialogs.
- **Audit log tampering**: Canonical JSON hash chain detects row mutation even after JSONB key reordering (`tests/ha_core.test.js`).
- **Credential storage**: Browser client keeps Firebase tokens in memory on demand (never `localStorage`/`sessionStorage`); backend integration secrets are masked on read (`secret_configured: true`).

## Residual Risks & Honest Limits

- Authorized operators can still issue assessments within their signed scope (mitigated by immutable audit attribution and MFA).
- IshAstra has **not yet** undergone an independent third-party penetration test or SOC 2 / ISO 27001 certification (targeted in `ROADMAP.md`).
- When external scanner binaries (`nmap`, `nuclei`, `nikto`, `sqlmap`) are absent, external binary checks report `unavailable` honestly rather than running isolated host sandboxes.
