# Scope, Evidence & Artifact Key Management

IshAstra uses purpose-separated **HMAC-SHA256** secrets for signing audit chains, evidence bundles, Trust Passports, Emergency Roll-Call dossiers, Safe-Harbor permits, and commercial licenses, plus **Firebase Admin SDK** for Google Sign-In ID-token verification.

## Signing Secrets Matrix

| Environment Variable | Purpose | Module |
|---|---|---|
| `ISHASTRA_API_KEY` | Primary operator Bearer token for REST API & CI automation | `server.js` |
| `ISHASTRA_AUDIT_HMAC_KEY` | Seals `audit_entries` (`prev_hash` → `chain_hash`) in canonical JSON | `lib/audit_chain.js` |
| `ISHASTRA_BUNDLE_SECRET` | Signs exported evidence bundles verified via `POST /api/evidence/verify` | `server.js` |
| `ISHASTRA_PASSPORT_SECRET` | Signs `PASSPORT.*`, `ATTEST.*`, `PERMIT.*`, and regulator dossiers | `lib/trust_network.js` |
| `ISHASTRA_LICENSE_SECRET` | Signs commercial offline `ISHA.*` license keys | `lib/licensing.js` |

## Production Key Custody

- Generate distinct 32-byte keys (`openssl rand -hex 32`) per environment and never reuse one secret across purposes.
- Store keys in your cloud Secret Manager or `0600` `.env` file outside Git.
- In `NODE_ENV=production`, `server.js` logs a startup warning if signing secrets are omitted and fall back to ephemeral runtime keys (ephemeral keys invalidate tokens across restarts).

## Verification & Rotation

- Verify evidence bundle integrity and detect member or signature tampering via `POST /api/evidence/verify`.
- Verify Trust Passports (`POST /api/passports/verify`), Safe-Harbor Permits (`POST /api/permits/verify`), and the full audit hash chain (`GET /api/audit/verify`).
- Safe-Harbor permits support immediate kill-switch revocation (`POST /api/permits/:id/revoke`), persisted in `revoked_permit_ids`.
- Archive exported evidence bundles alongside the corresponding verification record whenever intentionally rotating signing keys.
