# Capacity and scaling

The supported production baseline is a single host running the
[PostgreSQL Compose deployment](https://github.com/hacker-194/IshAstra/blob/main/docs/quickstart/production.md).
An experimental Patroni profile adds automatic failover on one Docker host;
there is no supported multi-host scaling topology.

## Scale vertically

For a single host, monitor CPU, memory, disk, queue depth, and assessment
duration. Increase host resources or adjust `ISHASTRA_WORKERS` gradually, then
measure with representative authorized workloads. No general production
throughput or concurrency ceiling is claimed.

Do not treat example metrics, Helm replica settings, or queue implementations
as evidence that multiple application replicas are safe. PostgreSQL's durable
queue supports concurrent job claims, but multi-host scheduling and failover
remain unsupported.

## Limits

- One host; no multi-node HA or automatic failover.
- Assessment tools are not isolated in per-assessment containers.
- Production workers issue short-lived, job-bound gateway capability tokens.
  The single-host Compose deployment blocks direct target egress, so target
  traffic leaves only through the gateway; other topologies need an
  independently verified egress boundary.
- Capacity depends on the selected adapters, target behavior, host limits, and
  network. Benchmark the actual workload before setting service commitments.

For deployment status and operational checks, see
[Production deployment](../quickstart/production.md).
