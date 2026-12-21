# Architecture overview

IshAstra accepts authorized assessment jobs, checks targets against configured
scope, runs selected adapters, and stores findings and audit records. The
instance's `/openapi.json` is the authoritative API schema.

```text
Client
  │ Bearer API key
  ▼
FastAPI ──► job queue ──► worker
                              │
                              ├──► Scope Gate ──► built-in / external adapters ──► target
                              │
                              └──► findings, audit chain, evidence
                                         │
                                         ▼
                                   SQLite or PostgreSQL
```

## Components

- **API:** FastAPI routes use the `/api` prefix. Authentication uses API keys;
  optional OIDC/SAML browser sessions require operator configuration.
- **Job execution:** the API and worker use the configured queue. The
  `inprocess`, `sqlite`, and `postgres` modes have distinct durability and
  deployment characteristics; `redis-streams` and `k8s-jobs` are not HA
  guarantees. See [job architecture](jobs.md).
- **Scope Gate:** scope documents constrain targets and ports, resolve and pin
  destinations, and default-deny invalid or out-of-scope requests. Review the
  [Scope Gate guide](../scope-gate/concepts.md).
- **Adapters:** built-in checks and selected external tools produce normalized
  findings. A run can be partial or unavailable; inspect coverage before
  interpreting an empty result.
- **Audit and evidence:** application audit records are hash chained; evidence
  bundles can be signed and verified offline. Key custody and external
  retention remain operator responsibilities.
- **Persistence:** SQLite is for local use and supervised single-process
  pilots. The documented PostgreSQL production baseline is a single-host
  Compose deployment. An experimental Patroni profile adds automatic failover
  on one Docker host and passed a local leader-kill test; it is not a
  production multi-host guarantee.

## Egress and workload boundaries

The egress gateway validates capability tokens when a client supplies them.
Production queue workers issue a short-lived, job-bound token for each
assessment. The supported Compose deployment blocks direct target egress from
the API and queue process, so remote traffic leaves only through the gateway.
Assessment tools are not isolated in per-assessment containers. Other deployment
topologies require independently verified egress controls and trusted
workloads.

The repository does not provide a production multi-host Kubernetes topology,
production-certified PostgreSQL failover, or an availability SLA. See
[production deployment](../quickstart/production.md) and
[known limitations](../operations/limitations.md).

## Further reading

- [Root architecture reference](https://github.com/hacker-194/IshAstra/blob/main/ARCHITECTURE.md)
- [Assessments API](../api/assessments.md)
- [PostgreSQL Compose deployment](https://github.com/hacker-194/IshAstra/blob/main/docs/quickstart/production.md)
- [Claims and verification status](https://github.com/hacker-194/IshAstra/blob/main/CLAIMS.md)
