# Production deployment

This guide describes the deployment options that exist in the repository and
their limits. It is not a certification or an availability guarantee.

## Status and supported topology

The supported PostgreSQL deployment baseline is a **single Linux host** running
the [single-host Compose stack](https://github.com/hacker-194/IshAstra/blob/main/deploy/single-host/README.md). It uses
PostgreSQL, a one-shot migration service, a restricted runtime database role,
Redis for shared rate limits, an API process with PostgreSQL queue consumers,
a gateway service, and Caddy for TLS. SQLite remains available for local use
and supervised single-process pilots.

| Topology | Status | Limits |
|---|---|---|
| SQLite, one process | Supported for local use and supervised pilots | Single writer; no HA |
| PostgreSQL single-host Compose | Supported deployment baseline | One host; no automatic failover or tested HA |
| Multiple PostgreSQL writers or hosts | Not supported as a production topology | No HA controller or multi-node operational guarantee |
| Active/active, automatic failover, shared SaaS tenancy | Not supported | Do not infer support from database or tenant-related code |

The Compose stack is not yet a complete isolation boundary for untrusted
assessment code. Its internal networks block direct target egress from the API
and queue process; target traffic can leave through the gateway only. However,
the PostgreSQL queue issues short-lived gateway capability tokens that are bound
to the job, tenant, target scope, policy, and pinned destination. Assessments
still do not run in separate containers. This network boundary is specific to
the Compose stack and is not a substitute for per-job isolation.

## Deploy the PostgreSQL stack

Follow the [single-host deployment runbook](https://github.com/hacker-194/IshAstra/blob/main/deploy/single-host/README.md)
for prerequisites, secrets, signed-scope provisioning, startup, backups, and
upgrade steps. In brief:

1. Provide a maintained Linux host, Docker Engine with Compose, and DNS/TLS
   access on ports 80 and 443.
2. Set unique database owner/runtime passwords, API key, audit HMAC key, and
   encryption key in a mode-`0600` `.env` file. Store recoverable copies in a
   secure secret manager.
3. Generate a narrowly scoped authorization on a trusted workstation. Sign it
   with an Ed25519 key; transfer only the signed scope and public JWKS to the
   deployment host. Keep the private signing key off-host.
4. Start with `docker compose up -d --build`. The migration service runs as the
   database owner before the API and gateway start; runtime services use the
   restricted application role.
5. Check `/api/ready` and audit-chain verification before accepting work.
   `/api/health` is liveness only.

Pin deployment images to a reviewed release or digest where available. Do not
expose PostgreSQL or internal service ports publicly. Restrict host access,
apply security updates, and collect logs and readiness alerts.

## Backups and recovery

Use PostgreSQL-native backups for the Compose deployment, for example:

```bash
docker compose exec -T postgres pg_dump -U ishastra -Fc ishastra > ishastra.dump
```

Store database backups off-host and protect them with the same care as
`.env`, the audit/encryption keys, and assessment data. Back up the signed
scope and public JWKS. Retain the private scope-signing key separately.

The SQLite `ishastra backup` and `ishastra standby-promote` flows are not
PostgreSQL recovery procedures. PostgreSQL restore, failover, RTO, and RPO must
be designed and rehearsed by the operator; this repository does not provide an
automated PostgreSQL standby workflow or guarantee measured recovery times.

## Pre-deployment checks

The repository includes an environment preflight. Run it against the actual
deployment settings and scope; a passing preflight checks configuration, not
end-to-end gateway enforcement or the safety of a target:

```bash
python3 scripts/production_preflight.py \
  --env-file /etc/ishastra/ishastra.env \
  --scope-file /etc/ishastra/scope.json \
  --backup-dir /backups
```

The Compose CI smoke job exercises PostgreSQL startup, migrations, readiness,
authentication, and scope denial. It deliberately does not run an assessment
because production token issuance is not implemented. CI does not prove
managed-PostgreSQL compatibility, multi-host failover, per-assessment
isolation, gateway-token integration, or an independent security audit.

## Go-live checklist

- [ ] One host and one writer; internal ports are not publicly exposed
- [ ] Unique secrets stored securely; restore access to audit/encryption keys tested
- [ ] Signed, narrowly scoped, unexpired authorization; denial behavior tested
- [ ] `/api/ready` and audit-chain verification pass
- [ ] Off-host PostgreSQL backup taken and restore rehearsed
- [ ] Confirm the Compose network boundary; remote assessments remain blocked until gateway-token integration is complete
- [ ] Assessment workload and extensions are trusted; no per-assessment sandbox is provided
- [ ] Image/source version pinned and security updates scheduled
- [ ] Operators know the manual recovery process and its unmeasured RTO/RPO

For known product limitations, see [Limitations](../operations/limitations.md)
and [Worker security](../security/WORKER_SECURITY.md).
