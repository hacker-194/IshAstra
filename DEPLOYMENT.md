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

# Scope document & egress controls
ISHASTRA_SCOPE_FILE=scope.example.json
ISHASTRA_WEBHOOK_ALLOWLIST=hooks.slack.com,api.github.com   # optional comma-separated webhook allowlist
ISHASTRA_JOB_QUEUE_FILE=/tmp/ishastra-jobs.json           # local queue fallback when SQL_* is omitted

# PostgreSQL / Cloud SQL connection (leave blank only for local non-SQL mode)
SQL_HOST=/app/cloudsql/<project>:<region>:<instance>   # or IP / hostname
SQL_PORT=5432
SQL_DB_NAME=ishastra
SQL_USER=ishastra_app
SQL_PASSWORD=<app-password>
SQL_ADMIN_USER=postgres
SQL_ADMIN_PASSWORD=<admin-password>
SQL_SSL=false   # set true for TLS-only managed databases
```

In `NODE_ENV=production`, the server refuses to start if required secrets are missing, shorter than 16 characters, still use demo/placeholder values, or if `SQL_HOST`, `SQL_DB_NAME`, `SQL_USER`, or `SQL_PASSWORD` are empty. This prevents accidental in-memory or weak-key production deployments.

For host/container network containment when running optional native external scanners (`nmap`, `nuclei`, `nikto`, `sqlmap`), review and adapt `scripts/egress-firewall.sh` inside a dedicated network namespace or `CAP_NET_ADMIN` firewall setup.

Ensure `firebase-config.json` and `firebase-applet-config.json` contain your matching Firebase project config when Google Sign-In is enabled. Firebase Admin uses Application Default Credentials (`GOOGLE_APPLICATION_CREDENTIALS` or Google Cloud metadata).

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

Run the preflight check before a pilot or deployment (set `ISHASTRA_BASE_URL` to also test the running server):

```bash
npm run preflight
```

Preflight checks Node.js version, production secrets (plus warnings for unsafe test overrides and empty webhook allowlists), SQL variables, matching `firebase-config.json` / `firebase-applet-config.json` project IDs, the scope file, PostgreSQL connectivity, and the 5 tables. If you intentionally use local preview mode, add `-- --allow-insecure` to downgrade secret/database failures to warnings.

---

## Docker & Compose Deployment

Build and run the non-root Node.js 22 Alpine container (`Dockerfile`):

```bash
docker build -t ishastra:4.0.2 .
docker run -d --name ishastra -p 127.0.0.1:3000:3000 --env-file .env ishastra:4.0.2
curl -fsS http://127.0.0.1:3000/api/health
```

For `examples/docker-compose.postgres.yml`, set all five `ISHASTRA_*` secrets in `.env` first; the example file no longer provides demo defaults.

Or validate and run with the hardened root `docker-compose.yml` (read-only root filesystem, dropped Linux capabilities, `no-new-privileges`, `tmpfs /tmp`). Set strong secrets in `.env` before starting because `NODE_ENV=production`:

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

## HTTP Security Headers

The app sends baseline browser security headers on all responses: `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, and `Cross-Origin-Opener-Policy`. `Strict-Transport-Security` is sent automatically when `NODE_ENV=production` or the request arrives over HTTPS through the trusted reverse proxy.

The Content-Security-Policy allows only the app's own files plus Google Fonts and the Firebase/Google sign-in domains. If you add a new external script, frame, image host, or API endpoint, update `CONTENT_SECURITY_POLICY` in `server.js` and retest Google sign-in.

Verify headers after deployment:

```bash
curl -sI https://your-domain.example/ | grep -iE 'content-security-policy|x-frame-options|strict-transport-security'
```

---

## Backups, Upgrades & Rollback

1. **Before upgrading**, export a custom-format PostgreSQL backup and store it off-host:
   ```bash
   scripts/backup-db.sh ishastra-backup.dump
   ```
2. Back up all signing keys (`ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_BUNDLE_SECRET`, `ISHASTRA_LICENSE_SECRET`, `ISHASTRA_PASSPORT_SECRET`), `firebase-config.json`, and `firebase-applet-config.json` in your secret manager. Rotating signing keys invalidates previously signed offline tokens unless rotated intentionally.
3. Verify the archive and rehearse a restore into a staging database before trusting backups:
   ```bash
   scripts/restore-db.sh --verify ishastra-backup.dump
   scripts/restore-db.sh ishastra-backup.dump --confirm
   ```
4. For HTTPS TLS termination, adapt `examples/Caddyfile` (or your cloud ingress/load balancer) in front of `127.0.0.1:3000`.
5. For upgrades, push schema changes (`npx drizzle-kit push --config=src/db/drizzle.config.ts --force`), deploy the reviewed container digest or commit SHA, and verify `/api/ready` and `/api/audit/verify`.
6. When `NODE_ENV=production`, `server.js` refuses to start if any required secret, placeholder value, or SQL variable is missing. Run `npm run preflight` after configuring `.env`.

## Verified Pilot Test (PostgreSQL)

A local Docker test was run with PostgreSQL 16: schema push created 5 tables, production startup succeeded with strong secrets, scope/assessment/asset/audit data persisted, and after a server restart the scope, jobs, assets, and valid audit chain were present. Repeat this on your pilot host:

```bash
npm run preflight
curl -fsS http://127.0.0.1:3000/api/ready
# Create a scope, run an assessment, then restart the server and confirm records still exist
```

---

## Pre-Production Go-Live Checklist

- [ ] Strong unique secrets configured for `ISHASTRA_API_KEY`, `ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_BUNDLE_SECRET`, `ISHASTRA_LICENSE_SECRET`, and `ISHASTRA_PASSPORT_SECRET`
- [ ] `npm run preflight` passes for the deployment environment
- [ ] PostgreSQL connected via `SQL_*` vars and Drizzle schema pushed (`5` core tables)
- [ ] `firebase-config.json` verified and OAuth authorized domains updated for your production domain
- [ ] `scope.example.json` replaced with a signed/reviewed production authorization scope (`ISHASTRA_SCOPE_FILE`)
- [ ] TLS termination active in front of port `3000`; HSTS and CSP headers verified
- [ ] Database backup taken and restore verified
- [ ] Monitoring and alerting configured for `/api/health`, `/api/ready`, disk use, and backup failures
- [ ] Real Google sign-in, assessment, evidence export, Trust Passport, and permit flows tested on the pilot host
- [ ] External third-party audit/pentest scheduled if handling regulated BFSI / telecom production workloads
