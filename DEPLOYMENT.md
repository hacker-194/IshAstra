# Deployment Operations

## Prerequisites

- **Node.js 22 or newer** (Node.js 22 LTS recommended) and `npm`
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
ISHASTRA_PASSPORT_SECRET=<32-byte hex>

# Required production sign-in allowlist (set at least one)
ISHASTRA_ALLOWED_DOMAINS=your-org.example
# ISHASTRA_ALLOWED_EMAILS=lead@your-org.example

# Scope document & egress controls (no default fallback; leave empty to configure via /api/scope)
ISHASTRA_SCOPE_FILE=
ISHASTRA_EXTERNAL_SCANNERS=   # set to 1 (or true/on/yes) to enable optional nmap/nuclei/nikto/sqlmap binaries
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

External scanner binaries (`nmap`, `nuclei`, `nikto`, `sqlmap`) are disabled by default. Set `ISHASTRA_EXTERNAL_SCANNERS=1` (`true`/`on`/`yes`) only where they are installed and needed. For host/container network containment when running optional native external scanners, review and adapt `scripts/egress-firewall.sh` inside a dedicated network namespace or `CAP_NET_ADMIN` firewall setup.

Ensure `firebase-config.json` contains your Firebase project config when Google Sign-In is enabled. Firebase Admin uses Application Default Credentials (`GOOGLE_APPLICATION_CREDENTIALS` or Google Cloud metadata).

---

## PostgreSQL Schema Setup & Start (Native Node.js)

```bash
npm ci --no-audit --no-fund
npm run db:migrate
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

Preflight checks Node.js version, production secrets (plus warnings for unsafe test overrides and empty webhook allowlists), SQL variables, `firebase-config.json` required fields, the optional scope file, PostgreSQL connectivity, and the 5 tables. If you intentionally use local preview mode, add `-- --allow-insecure` to downgrade secret/database failures to warnings.

---

## Docker & Compose Deployment

Build and run the non-root Node.js 22 Alpine container (`Dockerfile`):

```bash
docker build -t ishastra:4.0.2 .
docker run -d --name ishastra -p 127.0.0.1:3000:3000 --env-file .env ishastra:4.0.2
curl -fsS http://127.0.0.1:3000/api/health
```

The root `docker-compose.yml` includes PostgreSQL 16 (`postgres` service with healthcheck and persistent volume), an optional `backup` profile, and a hardened non-root app container (read-only root filesystem, dropped Linux capabilities, `no-new-privileges`, `tmpfs /tmp`). Set all four `ISHASTRA_*` secrets and `SQL_PASSWORD` in `.env` before starting because `NODE_ENV=production`:

```bash
docker compose config --quiet
docker compose up -d --build
# Run reviewed database migrations
docker compose exec ishastra npm run db:migrate
```

---

## Public Production TLS Deployment

Use the production overlay when the service must be reachable on the internet. Caddy obtains and renews a real certificate for `ISHASTRA_DOMAIN`. The application stays bound to loopback.

Prerequisites:
- A DNS `A`/`AAAA` record for `ISHASTRA_DOMAIN` points to this host.
- Inbound TCP ports `80` and `443` are reachable; Caddy needs port `80` for the ACME challenge and redirect.
- Set `ISHASTRA_BASE_URL=https://<ISHASTRA_DOMAIN>` and add the same host to the Firebase authorized domains.
- Set `ISHASTRA_ALLOWED_DOMAINS` (or `ISHASTRA_ALLOWED_EMAILS`) to your real organization domain.
- The production overlay enables `ISHASTRA_REQUIRE_MFA=1`, `ISHASTRA_REQUIRE_APPROVAL=1`, and `ISHASTRA_REQUIRE_INDEPENDENT_APPROVER=1` by default. Enroll TOTP MFA before privileged actions; override only with a documented risk decision.
- Keep `ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE=0`.

Start the public stack:

```bash
ISHASTRA_DOMAIN=security.example.com \
  docker compose -f docker-compose.yml -f docker-compose.production.yml up -d --build
```

Check the certificate and headers:

```bash
curl -fsS https://security.example.com/api/health
curl -sI https://security.example.com/ | grep -iE 'strict-transport-security|content-security-policy|x-frame-options'
```

Caddy stores certificates and account data in the `caddy_data` and `caddy_config` volumes. Back them up with the database backup. Do not use `tls internal` for a public service.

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

1. **Before upgrading**, export a custom-format PostgreSQL backup (writes a `.sha256` sidecar and optionally prunes dumps older than `BACKUP_RETENTION_DAYS`):
   ```bash
   scripts/backup-db.sh ishastra-backup.dump
   ```
   For scheduled backups, adapt `examples/cron-backup.sh` or run `docker compose --profile backup run --rm backup`.
2. Back up all signing keys (`ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_BUNDLE_SECRET`, `ISHASTRA_PASSPORT_SECRET`) and `firebase-config.json` in your secret manager. Rotating signing keys invalidates previously signed offline tokens unless rotated intentionally.
3. Verify the checksum, archive, and rehearse a restore into a temporary database before trusting backups:
   ```bash
   scripts/restore-db.sh --verify ishastra-backup.dump
   scripts/test-backup-restore.sh --restore-temp
   ```
4. **Error monitoring**: Set `ISHASTRA_ERROR_WEBHOOK_URL` to send redacted structured error alerts to an allowlisted HTTPS endpoint. Admins can inspect/clear recent in-memory redacted errors via `GET /api/ops/errors` and `POST /api/ops/errors/clear`.
5. **Firebase Authorized Domains**: In Firebase Console → Authentication → Settings → Authorized domains, remove unused preview hosts and keep only your production hostname alongside `ISHASTRA_ALLOWED_DOMAINS` / `ISHASTRA_ALLOWED_EMAILS`.
6. For HTTPS TLS termination, adapt `examples/Caddyfile` (or your cloud ingress/load balancer) in front of `127.0.0.1:3000`.
7. For upgrades, run `npm run db:migrate` (safe idempotent SQL migrations tracked in `schema_migrations`), deploy the reviewed container digest or commit SHA, and verify `/api/ready` and `/api/audit/verify`.
8. When `NODE_ENV=production`, `server.js` refuses to start if any required secret, placeholder value, or SQL variable is missing. Run `npm run preflight` after configuring `.env`.

### Lost audit key

`ISHASTRA_AUDIT_HMAC_KEY` seals every audit entry, so it cannot be changed on an existing database: with another value the
server answers 503 and writes nothing. Put the previous value back. If it is lost, stop the application, take a backup, set
the old log aside as the database administrator and start again with the new key:

```sql
CREATE TABLE audit_entries_archive AS TABLE audit_entries;
TRUNCATE audit_entries;
```

The archived entries stay readable, but they can no longer be verified.

## Pilot Smoke Check (PostgreSQL)

After deploying against PostgreSQL, run this check on the pilot host: confirm the schema has 5 tables, confirm production startup succeeds with strong secrets, create a scope, run an assessment, restart the server, and verify the scope, jobs, assets, and audit chain are still present.

```bash
npm run preflight
curl -fsS http://127.0.0.1:3000/api/ready
curl -fsS http://127.0.0.1:3000/api/health
# Create a scope, run an assessment, then restart the server and confirm records still exist
```

---

## Pre-Production Go-Live Checklist

- [ ] Strong unique secrets configured for `ISHASTRA_API_KEY`, `ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_BUNDLE_SECRET`, and `ISHASTRA_PASSPORT_SECRET`
- [ ] `ISHASTRA_ALLOWED_EMAILS` or `ISHASTRA_ALLOWED_DOMAINS` configured (required in production)
- [ ] `npm run preflight` passes for the deployment environment
- [ ] PostgreSQL connected via `SQL_*` vars and Drizzle schema pushed (`5` core tables)
- [ ] `firebase-config.json` verified and OAuth authorized domains updated for your production domain
- [ ] Explicit reviewed authorization scope set via `ISHASTRA_SCOPE_FILE` or approved via `POST /api/scope` (no default fallback)
- [ ] Public production overlay started with a real `ISHASTRA_DOMAIN`; certificate and HTTPS redirect verified
- [ ] HSTS and CSP headers verified from the public hostname
- [ ] `ISHASTRA_REQUIRE_APPROVAL=1` and, if required, `ISHASTRA_REQUIRE_INDEPENDENT_APPROVER=1`
- [ ] TOTP MFA enrolled for every privileged user
- [ ] Database and Caddy certificate volumes backed up; restore tested off-host
- [ ] Monitoring and alerting configured for `/api/health`, `/api/ready`, disk use, certificate expiry, and backup failures
- [ ] Real Google sign-in, assessment, evidence export, Trust Passport, and permit flows tested on the pilot host
- [ ] External third-party audit/pentest scheduled if handling regulated BFSI / telecom production workloads
