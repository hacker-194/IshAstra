# Time-Boxed Authorization & Safe-Harbor Permits

IshAstra controls emergency or researcher-scoped access using **short-lived, explicitly bounded authorization policies** and **HMAC-signed Safe-Harbor Permits (`PERMIT.*`)** persisted with instant kill-switch revocation.

## 1. Scoped Engagement Windows

When issuing an assessment scope via `ISHASTRA_SCOPE_FILE` or `POST /api/scope`, keep `include` hosts narrow, specify `allowed_ports`, and attach a clear `authorization_ref` and `expires_at` timestamp (see `examples/scopes/nepal-bfsi.scope.json`).

## 2. Safe-Harbor Digital Testing Permits (`PERMIT.*`)

For researcher or emergency third-party testing authorizations, issue a time-boxed `PERMIT.*` token via `POST /api/permits`:

- Binds authorized host patterns, tester identity, emergency SOC contact, and expiration (`valid_hours`).
- Signed with HMAC-SHA256 (`ISHASTRA_PASSPORT_SECRET`).
- Verified via `POST /api/permits/verify`.
- **Instant Kill-Switch**: Calling `POST /api/permits/:id/revoke` persists the permit ID in PostgreSQL (`revoked_permit_ids`) and immediately rejects subsequent verification calls, logging an audit chain event.

## 3. Break-Glass Security Controls

- All scope updates (`POST /api/scope`) and permit revocations (`POST /api/permits/:id/revoke`) require authenticated credentials and append an immutable record to `audit_entries`.
- Organization administrators can enable RFC 6238 TOTP MFA (`lib/mfa.js`) for operator accounts and verify audit integrity anytime via `GET /api/audit/verify`.
