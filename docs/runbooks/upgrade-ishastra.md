# IshAstra Upgrade Runbook

Step-by-step procedure for upgrading **IshAstra (Node.js 22 / Express 5 / PostgreSQL)** safely with verified backups and integrity checks.

## 1. Pre-Upgrade Checks & Backup

```bash
# 1. Confirm current health, readiness, and audit integrity
curl -fsS http://127.0.0.1:3000/api/health
curl -fsS http://127.0.0.1:3000/api/ready
curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" http://127.0.0.1:3000/api/audit/verify

# 2. Take a PostgreSQL custom-format backup (CRITICAL)
pg_dump -h "$SQL_HOST" -U "$SQL_ADMIN_USER" -d "$SQL_DB_NAME" -Fc -f "ishastra-pre-upgrade.$(date +%Y%m%d_%H%M%S).dump"

# 3. Verify signing secrets and scope document are backed up off-host
test -f "${ISHASTRA_SCOPE_FILE:-scope.example.json}"
```

## 2. Deploy Updated Code & Push Drizzle Schema

```bash
git fetch origin
git checkout v4.0.2

npm install --no-audit --no-fund
npm run lint
npm run build
npm test

# Push additive PostgreSQL schema changes
npx drizzle-kit push --config=src/db/drizzle.config.ts --force
```

Or via Docker / Compose:

```bash
docker compose -f examples/docker-compose.postgres.yml build
docker compose -f examples/docker-compose.postgres.yml up -d
```

## 3. Post-Upgrade Verification

```bash
curl -fsS http://127.0.0.1:3000/api/health
curl -fsS http://127.0.0.1:3000/api/ready
curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" http://127.0.0.1:3000/api/compliance/verify
curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" http://127.0.0.1:3000/api/audit/verify
```

Confirm `"ready": true`, `"audit_chain": true`, and `"passed_checks": 20`.

## 4. Rollback

If any readiness or audit verification check fails:

1. Stop the updated Node.js process or container.
2. Restore the PostgreSQL snapshot using `pg_restore --clean --if-exists -h "$SQL_HOST" -U "$SQL_ADMIN_USER" -d "$SQL_DB_NAME" <backup.dump>`.
3. Redeploy the previous container tag or commit SHA and re-verify `/api/ready` and `/api/audit/verify`.