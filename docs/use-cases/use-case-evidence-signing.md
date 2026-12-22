# Use case: evidence bundle signing and verification

## Goal

Produce tamper-evident audit evidence and signed exports from an IshAstra
deployment, and verify their integrity later.

## Evidence surfaces

- **Hash-chained audit log** (`lib/audit_chain.js`): every entry links to the
  previous entry with HMAC-SHA256 keyed by `ISHASTRA_AUDIT_HMAC_KEY`.
  Verify with `GET /api/audit/verify` and export with `GET /api/audit/export`
  (`format=ndjson` or `format=cef`).
- **Compliance evidence packs** (`lib/compliance.js`): exported per framework
  through `GET /api/compliance/evidence-pack/{id}`.
- **Roll-call regulator dossiers** (`lib/trust_network.js`): SHA-256 digest and
  HMAC signature from `GET /api/rollcalls/{id}/dossier`.
- **Trust Passport tokens** (`PASSPORT.*`) and **Safe-Harbor Permits**
  (`PERMIT.*`): HMAC-signed tokens verified through the matching `/verify`
  endpoints.

## Signing keys

- `ISHASTRA_AUDIT_HMAC_KEY` protects the audit chain.
- `ISHASTRA_BUNDLE_SECRET`, `ISHASTRA_LICENSE_SECRET`, and
  `ISHASTRA_PASSPORT_SECRET` sign evidence bundles, offline licenses, and
  Trust Passport / Roll-Call / Permit tokens.
- Keep keys in a secret manager. If a signing key is omitted, the server
  generates an ephemeral key at startup and previously signed tokens will not
  verify after restart.

Chain verification detects edits to stored entries. It does not by itself
prove that an external action was performed or that a target is compliant.
