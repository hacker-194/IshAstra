# Scope Policies & Pattern Rules

`checkScopeGate()` in `lib/scope_gate.js` enforces host, wildcard, exclusion, protocol, and port policies on every assessment submission.

## Host Matching Rules (`hostMatchesPattern`)

- Exact match: `"api.example.com"` matches `api.example.com` only (case-insensitive, trailing `.` normalized).
- Subdomain wildcard: `"*.example.com"` matches `app.example.com` and `v1.api.example.com`, **not** the apex domain `example.com`. Include both `"example.com"` and `"*.example.com"` if both are authorized.
- `exclude` overrides `include`: If a hostname matches any pattern in `exclude`, it is rejected even when matched by an `include` wildcard.
- IPv6 brackets are normalized so `[2001:db8::1]` matches `"2001:db8::1"`.

## Protocol & Port Enforcement

- Only `http:` and `https:` URLs are permitted for assessments.
- When `allowed_ports` is non-empty (for example `[443, 8443]`), targets on any unlisted port (`:22`, `:8080`, etc.) fail closed with HTTP `403`.
- Missing scope documents fail closed (`allowed: false`).

## Verification Tests

All host normalization, wildcard boundaries, exclusion precedence, port checks, and file-loading behavior are verified automatically in `tests/scope_gate.test.js` (`npm test`).
