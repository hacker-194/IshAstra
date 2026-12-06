# Disaster recovery

This page describes the scope of recovery guidance in the repository. IshAstra
does not provide a multi-region recovery system, managed backup service,
automated failover, or measured recovery-time and recovery-point objectives.

## Supported production baseline

The documented baseline is a single host running the PostgreSQL Compose
deployment. Recovery requires operator-managed backups, a replacement host,
database restore, deployment secrets, signed scope files, and traffic
reconfiguration.

1. Fence the failed or compromised host so it cannot accept writes.
2. Select a verified backup and restore it to the intended PostgreSQL
   deployment using the [restore runbook](restore.md).
3. Restore the matching public JWKS and signed scope. Retrieve secrets from the
   approved secret manager; do not copy private signing keys to the app host.
4. Verify service readiness, audit-chain integrity, and a controlled authorized
   assessment.
5. Reopen traffic only after validation, and record backup age, recovery
   actions, and observed data loss.

## Security incident or ransomware

Isolate the affected host and preserve logs, disks, and backups for
investigation. Do not restore into a potentially compromised environment.
Coordinate with the organization's incident-response and infrastructure
owners, rotate credentials that may have been exposed, and rebuild from a
trusted image before restoring data.

## Required operator preparation

- Define backup frequency, encryption, off-host storage, retention, and access
  controls.
- Rehearse restoring a backup to a separate environment.
- Decide how to fence the old host and prevent concurrent writers.
- Document DNS/TLS, key recovery, monitoring, and escalation procedures.
- Measure recovery time and data loss in your environment; do not infer them
  from queue leases, CI tests, or the SQLite standby helper.

See [backup](backup.md), [restore](restore.md), and
[failover status](failover.md). Multi-host PostgreSQL failover is unsupported;
the SQLite [standby promotion guide](warm-standby-promotion.md) is not a
PostgreSQL recovery procedure.
