# Secret and Signing-Key Rotation

Use your secret manager or a restricted `.env` (`chmod 600`) as the source of
truth. Never print secret values or place them in shell history. Environment
variables are read at process start, so restart IshAstra after changing them.

## Application secrets

- `ISHASTRA_API_KEY`: bootstrap Bearer API key.
- `ISHASTRA_AUDIT_HMAC_KEY`: keys the hash-chained audit log.
- `ISHASTRA_BUNDLE_SECRET`, `ISHASTRA_LICENSE_SECRET`,
  `ISHASTRA_PASSPORT_SECRET`: sign evidence bundles, offline licenses, and
  Trust Passport / Roll-Call / Permit tokens.
- `SQL_PASSWORD`: runtime PostgreSQL password.
- `firebase-config.json`: public Firebase web configuration and `projectId`.

## Rotation procedure

1. Identify every client that uses the secret being rotated.
2. Generate the new value in your secret manager without printing it:

   ```bash
   openssl rand -hex 32
   ```

3. Write the new value to the secret store and update `.env` or the container
   environment.
4. Restart IshAstra:

   ```bash
   docker compose up -d ishastra
   # or: systemctl restart ishastra
   ```

5. Verify before revoking the old value:

   ```bash
   curl -fsS http://127.0.0.1:3000/api/ready
   curl -fsS -H "Authorization: Bearer $NEW_API_KEY" http://127.0.0.1:3000/api/audit/verify
   ```

6. Revoke the old credential with affected clients and record the change.

## Keys that need special care

- **`ISHASTRA_AUDIT_HMAC_KEY`**: changing it invalidates verification of
  existing audit entries. Only rotate after a verified backup and an approved
  maintenance plan.
- **`ISHASTRA_PASSPORT_SECRET` / `ISHASTRA_LICENSE_SECRET`**: old signed
  permits, passports, and license keys will no longer verify. Coordinate with
  holders and re-issue when needed.
- **`ISHASTRA_API_KEY`**: replacing it immediately rejects clients still using
  the old key. Prefer issuing per-tenant keys through `/api/auth/api-keys`, then
  rotate client credentials before changing the bootstrap key.
- **`SQL_PASSWORD`**: create the new database role/password first, update the
  app, verify connections, then revoke the old credential.
- **Ephemeral keys**: when a signing key is omitted, the server generates an
  ephemeral key at startup and all tokens reset on restart. Set fixed keys in
  production.

## Emergency response

For suspected compromise, contain access, preserve logs and backups, identify
affected clients and data, rotate only the affected credentials, and verify
service and audit integrity before returning traffic.
