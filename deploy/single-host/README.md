# Single-host PostgreSQL deployment

This Compose stack runs PostgreSQL, Redis for shared rate limits, a one-shot
schema migrator, the API, the egress gateway, and Caddy on one Linux host. The
API process consumes work from the PostgreSQL queue using `ISHASTRA_WORKERS`
concurrency; a separate `ishastra worker` service is not used by this queue
mode. PostgreSQL is the authoritative database for this deployment. The
runtime uses a restricted database role; migrations use the database owner.

The API, database, and Redis are on isolated internal networks. Redis is
private to the API's rate-limiting path and is not exposed to the host. The
gateway has the outbound route to target networks; Caddy has a separate
public-facing network for TLS and cannot access the database or cache networks.
The gateway requires a per-job capability token. PostgreSQL queue consumers
issue short-lived tokens bound to the job, tenant, target scope, policy, and
pinned destination. This deployment still does not isolate each assessment in
a separate container; use Kubernetes Jobs with a verified NetworkPolicy and
runtime isolation for per-assessment isolation.

This is a single-host deployment, not a highly available or multi-host
configuration. Review the [production deployment guide](../../docs/quickstart/production.md)
and [known limitations](../../docs/operations/limitations.md) before relying on
it for important work.

## Requirements

- Docker Engine 24+ with the Compose plugin.
- A Linux host with at least 2 vCPU and 4 GB RAM; allow more for deep scans.
- A DNS name pointed at the host, with inbound TCP ports 80 and 443 open.
- An installed IshAstra CLI on a trusted administration workstation to create
  and sign the scope document. Keep its private signing key off the server.

## Configure

```bash
cd deploy/single-host
cp .env.example .env
chmod 600 .env
```

Set `SITE_ADDRESS` to the public DNS name. Generate distinct values for
`POSTGRES_PASSWORD`, `ISHASTRA_APP_PASSWORD`, `ISHASTRA_API_KEY`,
`ISHASTRA_AUDIT_HMAC_KEY`, and `ISHASTRA_ENCRYPTION_KEY`. For example:

```bash
openssl rand -hex 32   # PostgreSQL passwords; run twice
openssl rand -base64 48 # API key and audit key; run twice
openssl rand -base64 32 # encryption key
```

Put each result in the matching `.env` entry. Do not reuse the owner password
as the runtime application password. Keep `.env` backed up in a secure secret
store; losing the audit or encryption key can make existing data unverifiable
or unreadable.

Create a narrowly scoped authorization on a trusted workstation. Use the same
`kid` for the signing key and the signed scope:

```bash
ishastra scope-wizard --output scope.json
ishastra scope-keygen --kid production-2026 --key scope-signing-key.pem --jwks scope-jwks.json
ishastra scope-sign --scope scope.json --key scope-signing-key.pem --kid production-2026
```

Copy only the signed `scope.json` and public `scope-jwks.json` into
`deploy/single-host/`. Do **not** copy `scope-signing-key.pem` to the server or
commit any of these files. The stack requires both files and rejects unsigned
or invalid scopes.

## Start and verify

```bash
docker compose up -d --build
docker compose ps
curl -fsS https://assess.example.com/api/ready
```

Replace the example hostname with `SITE_ADDRESS`. The `migrate` service creates
or upgrades the schema before the API and gateway start. Readiness
should report the database, audit chain, and scope as configured. `/api/health`
is a liveness check only.

## Backups and upgrades

Back up PostgreSQL off-host, along with the signed scope, `.env`, and Caddy's
certificate data. Store the private scope-signing key separately:

```bash
docker compose exec -T postgres pg_dump -U ishastra -Fc ishastra \
  > "ishastra-$(date -u +%Y%m%dT%H%M%SZ).dump"
```

Protect and test backups; a database dump does not contain the API, audit, or
encryption keys. Before upgrading, take a backup, update the image/source, and
run `docker compose up -d --build`; the migration service runs before the
application services. Verify `/api/ready` and audit-chain verification after
the upgrade.

The SQLite `ishastra backup` and warm-standby promotion commands do not back up
or restore this PostgreSQL deployment. There is no automated PostgreSQL
failover or bundled standby workflow.

## Security and operational limits

- One host and one writer; no HA, automatic failover, or multi-host deployment.
- The API and gateway run as the image's unprivileged user with a read-only
  root filesystem, dropped Linux capabilities, and `no-new-privileges`.
  Persistent state is on the named volume; `/tmp` is ephemeral.
- Redis is an ephemeral rate-limit store; restarting it resets rate-limit
  counters. It is not a job queue or a high-availability feature.
- PostgreSQL queue consumers issue job-bound capability tokens for external
  tool traffic. The Compose networks block direct egress and retain host
  firewall controls as defense in depth.
- Assessment tools are not isolated in per-assessment containers. Do not run
  untrusted extensions or weaken scope checks.
- Restrict access to the host and backups, keep the application patched, and
  test a restore before depending on it.

These limitations mean this stack is a hardened single-host deployment
baseline, not a claim of full enterprise production readiness.
