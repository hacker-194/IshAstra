# Multi-Node High Availability Status

**Current Supported Baseline (v4.0.2):** Single authoritative Node.js 22 writer instance backed by managed **PostgreSQL / Cloud SQL** (`DEPLOYMENT.md`).

Multi-writer active/active application scaling is **not supported in v4.0.2** and is tracked as a post-GA milestone on [ROADMAP.md](../../ROADMAP.md). Running multiple concurrent writers against one PostgreSQL instance is unsupported because each process keeps hydrated workspace state in memory.

## High Availability via Managed PostgreSQL

While the Node.js API tier runs as a single writer (`replicas: 1`), operators achieve durable data-tier resilience by connecting IshAstra to a **managed HA PostgreSQL / Cloud SQL** instance with automated failover and point-in-time recovery, combined with regular `pg_dump` backups and `GET /api/ready` health monitoring.

See [Production Deployment](../quickstart/production.md) and [Known Limitations](../operations/limitations.md).
