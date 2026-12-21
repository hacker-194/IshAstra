# API & Browser Authentication

IshAstra authenticates requests using **Firebase Google Sign-In ID tokens** (for browser users) and **Bearer API keys** (for CLI, CI/CD, and service automation), with optional **RFC 6238 TOTP MFA** (`X-MFA-Code`).

## 1. Public vs. Protected Endpoints

- **Public operational endpoints**: `GET /api/health`, `GET /api/ready`, `GET /api/auth/client-config`, `GET /auth/status`, `GET /api/public/passport/:id`, and `GET /api/pricing`.
- **Protected endpoints**: All `/api/*` assessment, scope, compliance, audit, organization, PTaaS, permit, roll-call, and license endpoints pass through `requireAuth`.
- **Local preview bypass**: Only when **both** PostgreSQL (`SQL_*` vars) **and** `ISHASTRA_API_KEY` are unset does `resolveTenantAsync()` permit local preview requests as `method: "local"`. When Cloud SQL / PostgreSQL or `ISHASTRA_API_KEY` is configured, unauthenticated calls return HTTP `401`.

## 2. Browser Authentication (Firebase Google Sign-In)

1. `public/auth.js` loads public Firebase configuration from `GET /api/auth/client-config`.
2. Users sign in via `signInWithPopup` (`GoogleAuthProvider`).
3. On each API call, `getFreshIdToken()` fetches a short-lived Firebase ID token in memory — tokens are **never** written to `localStorage` or `sessionStorage`.
4. `server.js` verifies the token via `adminAuth.verifyIdToken(token)` (`src/lib/firebase-admin.ts`) and upserts the user record in PostgreSQL (`users` table).

## 3. Bearer API Keys

Create or revoke API keys once authenticated:

```http
POST /api/auth/api-keys
Authorization: Bearer <id-token-or-api-key>
Content-Type: application/json
```

```json
{
  "name": "ci-runner-staging",
  "tier": "unlimited"
}
```

Use the issued key (prefixed `ishastra_`) or the configured root `ISHASTRA_API_KEY`:

```bash
curl -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  http://127.0.0.1:3000/api/compliance/verify
```

All key comparisons use `crypto.timingSafeEqual`.

## 4. TOTP Multi-Factor Authentication (`lib/mfa.js`)

Enroll RFC 6238 TOTP MFA via `/api/auth/mfa/setup` and `/api/auth/mfa/enable` (issues 8 `scrypt`-hashed one-time recovery codes). When `platformSettings.mfa_required` is enabled, sensitive routes require the `X-MFA-Code` header and return HTTP `403` when missing or invalid.

See [`SECURITY.md`](../../SECURITY.md) for the complete control summary.
