# Docker Compose deployments

This repository contains two Compose configurations with different purposes.
Do not treat them as interchangeable.

## Root Compose: development and integration

The root `docker-compose.yml` starts the local development/integration stack:
PostgreSQL, Redis, the API, egress gateway, monitoring services, reverse proxy,
and optional SSO. It bind-mounts source and example configuration, so it is not
the production image-only deployment.

It requires credentials through the root `.env` file. Do not expose its
development configuration to the internet. Use it for
local development, integration checks, and observability experiments.

## Single-host PostgreSQL deployment

For the repository's supported single-host PostgreSQL baseline, use
[single-host runbook](https://github.com/hacker-194/IshAstra/blob/main/docs/quickstart/production.md). That stack has a
separate migration service, a least-privilege runtime database role, signed
scope/JWKS mounts, the API's PostgreSQL queue consumers, internal Redis for
shared rate limiting, the gateway, and Caddy TLS termination. Redis is not the
job queue in this deployment. Its setup, backup, and limitations are documented
in that runbook. The dedicated `ishastra worker` command consumes Redis Streams,
so it is not used by this PostgreSQL deployment.

The single-host stack does not provide high availability or multi-host
failover. Its Docker networks restrict outbound routes to the gateway. The
`gateway-keys` service creates the capability keypair, and PostgreSQL queue
workers issue a short-lived, job-bound token for each assessment, so the
gateway admits an authorized remote target and rejects any request without a
valid token. The stack does not isolate assessments in per-assessment
containers. See [Egress enforcement](../architecture/EGRESS_ENFORCEMENT.md).

## Validation

Validate Compose syntax and required variable wiring without starting services:

```bash
# From the repository root:
docker compose config --quiet

# From deploy/single-host after configuring its .env and scope files:
cd deploy/single-host
docker compose config --quiet
```

The second command requires the single-host `.env` values. CI also runs the
single-host stack with a disposable signed scope and PostgreSQL.
