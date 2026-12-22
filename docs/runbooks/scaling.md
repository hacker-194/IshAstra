# Capacity and scaling

The supported production baseline is a single host running the
[PostgreSQL Compose deployment](https://github.com/hacker-194/IshAstra/blob/main/docs/quickstart/production.md).
There is no supported multi-host or multi-writer scaling topology.

## Scale vertically

For a single host, monitor CPU, memory, disk, database connections, and
assessment duration. Increase host resources or the PostgreSQL plan gradually,
then measure with representative authorized workloads. No general production
throughput or concurrency ceiling is claimed.

## Limits

- One authoritative Node.js writer; no multi-node HA or automatic failover.
- Assessment tools are not isolated in per-assessment containers.
- Optional external scanner binaries must be installed and enclosed by a
  network boundary you control.
- Capacity depends on the selected adapters, target behavior, host limits, and
  network. Benchmark the actual workload before setting service commitments.

For deployment status and operational checks, see
[Production deployment](../quickstart/production.md).
