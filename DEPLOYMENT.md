# Deployment operations

## Standalone Node.js 22 / Docker (Active Runtime)

Build and run the non-root production container on port `3000`:

```bash
cp .env.example .env
# Populate strong random values for all secrets in .env
docker build -t ishastra:4.0.2 .
docker run -d --name ishastra -p 3000:3000 --env-file .env ishastra:4.0.2
curl -fsS http://localhost:3000/api/health
```

Required environment variables for production:
- `PORT` (default `3000`)
- `NODE_ENV=production`
- `ISHASTRA_API_KEY`
- `ISHASTRA_AUDIT_HMAC_KEY`
- `ISHASTRA_BUNDLE_SECRET`
- `ISHASTRA_LICENSE_SECRET`
- `ISHASTRA_PASSPORT_SECRET`
- `ISHASTRA_SCOPE_FILE` (optional path to signed scope document)

Verification checks after startup:
- `GET /api/health` — liveness & runtime health
- `GET /api/compliance/verify` — confirms `20/20` regulatory & brand-hygiene checks
- `GET /api/audit/verify` — confirms hash-chained audit trail integrity

> **Production Readiness**: The standalone Node.js server uses in-memory storage and warns if signing secrets are ephemeral when `NODE_ENV=production`. Connect a persistent database (e.g., PostgreSQL) and pin all secrets in a secret manager before regulated production use.

---

## Single-Host PostgreSQL Compose (Upstream Reference Profile)

The canonical upstream baseline is the single-host PostgreSQL Compose
deployment. Follow [`docs/quickstart/production.md`](docs/quickstart/production.md)
for initial setup, signed-scope provisioning, startup, and backups. This page
collects recurring operator checks and points out the limits that affect
recovery.

## Start and verify

```bash
cd deploy/single-host
docker compose up -d --build
docker compose ps
curl -fsS https://assess.example.com/api/ready
```

`/api/health` is a liveness check; use `/api/ready` to check that the service
can accept work. The `migrate` service runs with the PostgreSQL owner role
before the API and gateway, which use the restricted runtime role.

## Routine operation

```bash
docker compose logs --since=1h ishastra gateway
docker compose exec -T postgres pg_dump -U ishastra -Fc ishastra > ishastra.dump
```

Store database backups off-host and test restoration before relying on them.
Keep recoverable copies of `.env` and the audit/encryption keys in a secure
secret manager. The database backup does not contain those secrets, the signed
scope, or Caddy's certificate data.

After changing the signed scope or public JWKS files, restart the consumers so
they reload the authorization configuration:

```bash
docker compose restart ishastra gateway
curl -fsS https://assess.example.com/api/ready
```

## Upgrades and rollback

1. Take and verify an off-host PostgreSQL backup.
2. Deploy a reviewed release or image digest.
3. Run `docker compose up -d`; the migration service must complete before
   application services start.
4. Verify readiness and audit-chain integrity, then run one authorized
   assessment to confirm that target traffic leaves only through the gateway.
5. If an upgrade fails, stop accepting work and follow the tested database
   restore procedure for that release. Do not assume that downgrading the
   application image reverses database migrations.

## Recovery and availability limits

This deployment is one host with no automated PostgreSQL failover, standby
promotion, or availability SLA. This repository does not claim measured
PostgreSQL RTO/RPO. The
[`warm standby runbook`](docs/runbooks/warm-standby-promotion.md) is not a
PostgreSQL recovery procedure.

The Compose networks block direct target egress from the API and route target
traffic only through the gateway. PostgreSQL queue consumers issue
job-bound capability tokens for those connections. Compose jobs share the API
process and are not isolated in separate containers. Other deployment types
need independently verified egress controls; per-assessment container
isolation is not provided.

For the complete go-live checklist, see
[`docs/quickstart/production.md`](docs/quickstart/production.md). For known
limitations and the threat model, see
[`docs/operations/limitations.md`](docs/operations/limitations.md) and
[`SECURITY.md`](SECURITY.md).
