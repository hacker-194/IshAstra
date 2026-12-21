# Production deployment

This guide describes the deployment options that exist in the repository and
their limits. It is not a certification or an availability guarantee.

## Status and supported topology

The supported PostgreSQL deployment baseline is a **single Linux host** running
the [single-host Compose stack](#deploy-the-postgresql-stack-single-host-runbook). It uses
PostgreSQL, a one-shot migration service, a restricted runtime database role,
Redis for shared rate limits, an API process with PostgreSQL queue consumers,
a gateway service, and Caddy for TLS. SQLite remains available for local use
and supervised single-process pilots.

| Topology | Status | Limits |
|---|---|---|
| SQLite, one process | Supported for local use and supervised pilots | Single writer; no HA |
| PostgreSQL single-host Compose | Supported deployment baseline | One host; no automatic failover in this baseline |
| Patroni + etcd + HAProxy profile | Experimental, single Docker host | Automated local leader-kill test passed on 2026-12-20; no cross-host, soak or measured RTO/RPO evidence |
| Multiple PostgreSQL writers or hosts | Not supported as a production topology | No multi-host HA guarantee outside the experimental profile |
| Active/active, automatic failover, shared SaaS tenancy | Not supported | Do not infer support from database or tenant-related code |

The Compose stack is not yet a complete isolation boundary for untrusted
assessment code. Its internal networks block direct target egress from the API
and queue process; target traffic can leave through the gateway only. However,
the PostgreSQL queue issues short-lived gateway capability tokens that are bound
to the job, tenant, target scope, policy, and pinned destination. Assessments
still do not run in separate containers. This network boundary is specific to
the Compose stack and is not a substitute for per-job isolation.

## Deploy the PostgreSQL stack (single-host runbook)

Prerequisites: a maintained Linux host, Docker Engine with Compose, DNS for the
public hostname, and inbound ports 80 and 443 for Caddy.

### 1. Prepare the environment file

```bash
cd deploy/single-host
cp .env.example .env
chmod 600 .env
# Edit .env: set SITE_ADDRESS and generate a unique value for each secret.
openssl rand -hex 24   # POSTGRES_PASSWORD, ISHASTRA_APP_PASSWORD
openssl rand -hex 32   # ISHASTRA_API_KEY, ISHASTRA_AUDIT_HMAC_KEY
openssl rand -base64 32   # ISHASTRA_ENCRYPTION_KEY
```

Store recoverable copies of every secret and key in a secure secret manager.
Do not reuse the database owner password as the application password.

### 2. Create and sign the scope on a trusted workstation

On a machine with the package installed (`pip install -c constraints.txt -e .`):

```bash
ishastra scope-keygen --kid prod-2026-q4 --key scope-signing-key.pem --jwks scope-jwks.json
# Create scope.json (or use: ishastra scope-wizard --output scope.json --key scope-signing-key.pem --jwks scope-jwks.json --sign)
ishastra scope-sign --scope scope.json --key scope-signing-key.pem --kid prod-2026-q4
```

Keep `scope-signing-key.pem` off the deployment host. Copy only the signed
`scope.json` and the public `scope-jwks.json` to `deploy/single-host/`.
The scope must include a valid `expires_at`, the authorized hosts/networks,
and the allowed ports; anything outside it is denied by the gate.

### 3. Start the stack

```bash
docker compose up -d --build
docker compose ps
docker compose logs -f migrate   # must exit 0 before the API starts
```

The migration service runs as the database owner before the API and gateway
start; runtime services use the restricted application role. The
`gateway-keys` service creates the capability keypair used by the gateway.

### 4. Verify before accepting work

```bash
curl -fsS https://assess.example.com/api/ready   # replace with SITE_ADDRESS
curl -fsS https://assess.example.com/api/health  # liveness only
```

Then run one authorized assessment to confirm that target traffic leaves only
through the gateway, and verify the audit chain.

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
authentication, and scope denial. It does not run an assessment because the CI
overlay sets `gateway_egress` to `internal`, so the gateway has no route to a
remote target. The supported Compose stack does issue gateway tokens: the
one-shot `gateway-keys` service creates the Ed25519 keypair, the API receives
`ISHASTRA_GATEWAY_URL` and the private key, the gateway receives the public
key, and queue workers issue short-lived, job-bound capability tokens. CI does
not prove managed-PostgreSQL compatibility, multi-host failover, per-assessment
isolation, gateway enforcement against a real remote target, or an independent
security audit.

## Go-live checklist

- [ ] One host and one writer; internal ports are not publicly exposed
- [ ] Unique secrets stored securely; restore access to audit/encryption keys tested
- [ ] Signed, narrowly scoped, unexpired authorization; denial behavior tested
- [ ] `/api/ready` and audit-chain verification pass
- [ ] Off-host PostgreSQL backup taken and restore rehearsed
- [ ] Confirm the Compose network boundary; the API has no direct target egress, and run one authorized assessment to prove traffic leaves only through the gateway
- [ ] Assessment workload and extensions are trusted; no per-assessment sandbox is provided
- [ ] Image/source version pinned and security updates scheduled
- [ ] Operators know the manual recovery process and its unmeasured RTO/RPO

For known product limitations, see [Limitations](../operations/limitations.md)
and [Worker security](../security/worker-security.md).
