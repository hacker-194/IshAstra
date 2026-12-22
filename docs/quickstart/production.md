# Production Deployment Guide

This guide documents the supported single-host **Node.js 22 + PostgreSQL (or Cloud SQL)** production topology and operational boundaries.

## Status and Supported Topology

| Topology | Status | Limits |
|---|---|---|
| **Single-host Node.js 22 + PostgreSQL / Cloud SQL** | Supported pilot & production baseline | Single writer process (`pg.Pool`, `SQL_POOL_MAX` default 20); TLS terminated by reverse proxy |
| **In-memory fallback mode** (`SQL_*` unset) | Local evaluation / preview only | State resets on restart; not for production retention |
| **Multi-writer active/active clustering** | Not supported yet | In-memory cache + DB hydration assumes single authoritative writer |

## Deployment Steps

### 1. Prepare Environment Secrets

Generate strong independent secrets (`openssl rand -hex 32`) in your secret manager or restricted `.env` (`chmod 600`):

- `PORT=3000`
- `NODE_ENV=production`
- `ISHASTRA_API_KEY`
- `ISHASTRA_AUDIT_HMAC_KEY`
- `ISHASTRA_BUNDLE_SECRET`
- `ISHASTRA_LICENSE_SECRET`
- `ISHASTRA_PASSPORT_SECRET`
- `ISHASTRA_SCOPE_FILE` (path to signed/reviewed scope JSON)
- `SQL_HOST`, `SQL_DB_NAME`, `SQL_USER`, `SQL_PASSWORD`, `SQL_ADMIN_USER`, `SQL_ADMIN_PASSWORD`

Verify `firebase-config.json` matches your Firebase project ID and authorized domains if Firebase Google Sign-In is enabled.

### 2. Provision PostgreSQL Schema

```bash
npm install --no-audit --no-fund
npx drizzle-kit push --config=src/db/drizzle.config.ts --force
```

Schema creates `users`, `workspace_state`, `workspace_records`, `audit_entries`, and `revoked_permit_ids`.

### 3. Build & Start Application

Native Node.js:
```bash
npm run lint
npm start
```

Or Docker container (`Dockerfile`):
```bash
docker build -t ishastra:4.0.2 .
docker run -d --name ishastra -p 127.0.0.1:3000:3000 --env-file .env ishastra:4.0.2
```

### 4. Verify Readiness & Integrity

```bash
curl -fsS http://127.0.0.1:3000/api/health
curl -fsS http://127.0.0.1:3000/api/ready
```

Confirm `"ready": true`, `"storage": "postgresql"`, and `"audit_chain": true`. With authentication headers, confirm `GET /api/compliance/verify` returns `20/20` and `GET /api/audit/verify` returns `valid: true`.

## Backups & Recovery

Take regular custom-format PostgreSQL dumps and store backups alongside encrypted copies of your signing keys in an off-host secret store:

```bash
pg_dump -h "$SQL_HOST" -U "$SQL_ADMIN_USER" -d "$SQL_DB_NAME" -Fc -f ishastra.dump
```

Rehearse a `pg_restore` drill onto a staging database before trusting backups.

## Pre-Launch Checklist

- [ ] Unique fixed `ISHASTRA_*` secrets set (`NODE_ENV=production` prints no ephemeral key warning)
- [ ] PostgreSQL connected (`SQL_*`) and Drizzle schema pushed
- [ ] Scope file reviewed and restricted strictly to authorized targets
- [ ] Reverse proxy HTTPS TLS enabled in front of port `3000`
- [ ] Off-host backup & restore rehearsed
- [ ] External third-party audit/pentest scheduled for regulated enterprise rollout

See [Known Limitations](../operations/limitations.md) and [SECURITY.md](../../SECURITY.md).
