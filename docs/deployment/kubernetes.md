# Kubernetes Deployment Notes

> **Current Supported Baseline:** Single-host **Node.js 22 + PostgreSQL / Cloud SQL** (`DEPLOYMENT.md`, `examples/docker-compose.postgres.yml`, or Cloud Run with single max-instances=1 writer).

The manifests under `deploy/helm/ishastra/` are legacy community reference charts from earlier multi-pod experiments and **are not CI-tested or certified for active/active multi-writer clustering** on v4.0.2.

## Why Single-Writer Today?

`server.js` maintains an in-process workspace cache hydrated lazily from PostgreSQL (`ensureDbHydrated()`) using `pg.Pool` (`max: 10`). Running multiple horizontal Node.js writer pods against one database would allow in-memory caches to diverge until distributed session/cache coordination is completed (tracked on [ROADMAP.md](../../ROADMAP.md)).

## Recommended Cloud Deployment

- Deploy the root `Dockerfile` (`node:22-alpine`, non-root user, port `3000`) as a **single authoritative replica** (`replicas: 1`) connected to managed PostgreSQL or Cloud SQL (`SQL_HOST`, `SQL_DB_NAME`, `SQL_USER`, `SQL_PASSWORD`).
- Terminate HTTPS TLS at your ingress controller, load balancer, or Cloud Run proxy.
- Configure liveness on `GET /api/health` and readiness on `GET /api/ready`.
