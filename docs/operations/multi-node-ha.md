# Multi-node high availability

**Multi-node production deployment and automatic failover are not currently
supported.** This page intentionally does not provide an install recipe:
replica counts, Redis Streams, PostgreSQL, or scheduler tables do not by
themselves establish a supported HA topology.

The supported PostgreSQL deployment baseline is one host, documented in the
[single-host runbook](https://github.com/hacker-194/IshAstra/blob/main/deploy/single-host/README.md). It has no automatic
database failover, multi-host recovery controller, or availability SLA.

## What exists

- PostgreSQL migrations, a durable PostgreSQL queue, and a least-privilege
  runtime role are exercised by tests.
- Redis Streams and scheduler/lease components exist in the codebase.
- The egress gateway validates capability tokens, and the PostgreSQL worker
  issues job-bound tokens. This is not evidence of tested HA or failover.

These features are not evidence of tested multi-node application behavior.
Do not run multiple API/worker replicas against a shared production deployment
unless you have independently validated the exact configuration and accept
unsupported behavior.

## Recovery

For the single-host PostgreSQL deployment, create and test PostgreSQL-native
backups and design an operator-managed restore procedure. The SQLite
[`warm standby runbook`](../runbooks/warm-standby-promotion.md) does not apply to
PostgreSQL. No PostgreSQL RTO/RPO or failover time is claimed.

For product limitations and the production checklist, see
[Production deployment](../quickstart/production.md) and
[Limitations](limitations.md).
