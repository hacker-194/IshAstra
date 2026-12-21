# Deployment Operations

## Prerequisites

- **Node.js 22** (or Node.js 20+) and `npm`
- **PostgreSQL 15+** (or Google Cloud SQL via Auth Proxy Unix socket or TCP host)
- **TLS Reverse Proxy** (Cloud Run ingress, Caddy, Nginx, or load balancer) in front of port `3000`
- Optional: Docker Engine + Docker Compose v2

---

## Environment Configuration

Copy `.env.example` to `.env` (never commit `.env`):

```bash
cp .env.example .env
chmod 600 .env
```

Generate strong random keys with `openssl rand -hex 32`:

```bash
# Required security & signing secrets in production
ISHASTRA_API_KEY=<32-byte hex or strong token>
ISHASTRA_AUDIT_HMAC_KEY=<32-byte hex>
ISHASTRA_BUNDLE_SECRET=<32-byte hex>
ISHASTRA_LICENSE_SECRET=<32-byte hex>
ISHASTRA_PASSPORT_SECRET=<32-byte hex>

# Scope document
ISHASTRA_SCOPE_FILE=scope.example.json

# PostgreSQL / Cloud SQL connection (leave blank only for local in-memory preview)
SQL_HOST=/app/cloudsql/<project>:<region>:<instance>   # or IP / hostname
SQL_DB_NAME=ishastra
SQL_USER=ishastra_app
SQL_PASSWORD=<app-password>
SQL_ADMIN_USER=postgres
SQL_ADMIN_PASSWORD=<admin-password>
```

Ensure `firebase-applet-config.json` contains your public Firebase web config and matching `projectId` if Google Sign-In is enabled.

---

## PostgreSQL Schema Setup & Start (Native Node.js)

```bash
npm install --no-audit --no-fund
npx drizzle-kit push --config=src/db/drizzle.config.ts --force
npm run lint
npm start
```

Check health and readiness:

```bash
curl -fsS http://127.0.0.1:3000/api/health
curl -fsS http://127.0.0.1:3000/api/ready
```

`/api/ready` confirms database hydration succeeded, audit chain verification passes, and reports `"storage": "postgresql"` when configured.

---

## Docker & Compose Deployment

Build and run the non-root Node.js 22 Alpine container (`Dockerfile`):

```bash
docker build -t ishastra:4.0.2 .
docker run -d --name ishastra -p 127.0.0.1:3000:3000 --env-file .env ishastra:4.0.2
curl -fsS http://127.0.0.1:3000/api/health
```

Or validate and run with the hardened root `docker-compose.yml` (read-only root filesystem, dropped Linux capabilities, `no-new-privileges`, `tmpfs /tmp`):

```bash
docker compose config --quiet
docker compose up -d --build
```

---

## Verification Checks After Startup

1. **Liveness**: `GET /api/health` → HTTP `200`, `status: "healthy"`.
2. **Readiness**: `GET /api/ready` → `ready: true`, `storage: "postgresql"`, `audit_chain: true`.
3. **Auth Config**: `GET /api/auth/client-config` → `auth_required: true`, `cloud_persistence: true`.
4. **Compliance Accuracy** (authenticated): `GET /api/compliance/verify` → `passed_checks: 20, total_checks: 20`.
5. **Audit Integrity** (authenticated): `GET /api/audit/verify` → `valid: true`.

---

## Backups, Upgrades & Rollback

1. **Before upgrading**, export a custom-format PostgreSQL backup and store it off-host:
   ```bash
   pg_dump -h "$SQL_HOST" -U "$SQL_ADMIN_USER" -d "$SQL_DB_NAME" -Fc -f ishastra-backup.dump
   ```
2. Back up all signing keys (`ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_BUNDLE_SECRET`, `ISHASTRA_LICENSE_SECRET`, `ISHASTRA_PASSPORT_SECRET`) and `firebase-applet-config.json` in your secret manager. Rotating signing keys invalidates previously signed offline tokens unless rotated intentionally.
3. Rehearse a restore (`pg_restore`) into a staging database before trusting backups.
4. For upgrades, push schema changes (`npx drizzle-kit push --config=src/db/drizzle.config.ts --force`), deploy the reviewed container digest or commit SHA, and verify `/api/ready` and `/api/audit/verify`.
5. Remember `.env` runtime secret check: when `NODE_ENV=production`, `server.js` logs a warning if `ISHASTRA_BUNDLE_SECRET`, `ISHASTRA_LICENSE_SECRET`, or `ISHASTRA_PASSPORT_SECRET` are omitted and falling back to ephemeral startup keys.

---

## Pre-Production Go-Live Checklist

- [ ] Strong unique secrets configured for `ISHASTRA_API_KEY`, `ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_BUNDLE_SECRET`, `ISHASTRA_LICENSE_SECRET`, and `ISHASTRA_PASSPORT_SECRET`
- [ ] PostgreSQL connected via `SQL_*` vars and Drizzle schema pushed (`5` core tables)
- [ ] `firebase-applet-config.json` verified and OAuth authorized domains updated for your production domain
- [ ] `scope.example.json` replaced with a signed/reviewed production authorization scope (`ISHASTRA_SCOPE_FILE`)
- [ ] TLS termination active in front of port `3000`
- [ ] Database backup taken and restore verified
- [ ] External third-party audit/pentest scheduled if handling regulated BFSI / telecom production workloads
