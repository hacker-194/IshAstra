# Failover status

IshAstra does not provide a supported multi-host or multi-region failover
topology. Do not follow an assumed active/active, regional failover, or
automatic PostgreSQL promotion procedure based on the manifests or queue
implementations in this repository.

The documented production baseline is a single host running PostgreSQL with
one API, worker, and gateway. If that host or database is unavailable:

1. Keep the affected services fenced from accepting writes.
2. Select a verified PostgreSQL backup and an operator-managed replacement
   host.
3. Follow the [restore runbook](restore.md), then validate readiness, audit
   integrity, and an authorized smoke assessment.
4. Route traffic only after the restored service is verified.

This is manual recovery, not failover. The repository provides no measured
RTO/RPO, automated promotion controller, split-brain prevention across hosts,
or availability SLA. Define and rehearse those procedures in your environment
before making an availability commitment.

The SQLite-only
[warm-standby promotion guide](warm-standby-promotion.md) does not apply to
PostgreSQL.
