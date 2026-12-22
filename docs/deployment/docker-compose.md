# Docker Compose deployments

This repository contains two Compose files with different purposes.

## Root Compose: single hardened container

The root `docker-compose.yml` runs the IshAstra API as one non-root container
with a read-only root filesystem, dropped Linux capabilities, and
`no-new-privileges`. It does not bundle PostgreSQL, Redis, or a reverse proxy.

- Leave `SQL_*` empty for in-memory preview mode, or set them in `.env` to
  connect to an external PostgreSQL / Cloud SQL instance.
- Put a TLS reverse proxy (Caddy, Nginx, or a cloud load balancer) in front of
  port `3000` for production traffic.

```bash
cp .env.example .env
docker compose config --quiet
docker compose up -d --build
curl -fsS http://127.0.0.1:3000/api/ready
```

## Local PostgreSQL stack

`examples/docker-compose.postgres.yml` runs IshAstra together with a PostgreSQL
16 container. Use it for local development or integration checks.

```bash
docker compose -f examples/docker-compose.postgres.yml up -d --build
docker compose -f examples/docker-compose.postgres.yml exec ishastra \
  npx drizzle-kit push --config=src/db/drizzle.config.ts --force
curl -fsS http://127.0.0.1:3000/api/ready
```

## Limits

Both stacks are single-host, single-writer deployments. They do not provide
high availability, automatic failover, or per-assessment container isolation.
See [production deployment](../quickstart/production.md) and
[known limitations](../operations/limitations.md).
