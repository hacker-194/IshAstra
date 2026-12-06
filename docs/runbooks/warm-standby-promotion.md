# SQLite standby promotion (supervised pilots only)

This procedure applies only to a SQLite database used for local or supervised
single-process pilot deployments. It does not apply to the supported
single-host PostgreSQL Compose deployment and does not provide automatic HA.

The command restores the newest valid SQLite backup and performs local
readiness checks. It does not fence another host, coordinate a distributed
lease, update DNS, or prevent split-brain across independent copies.

## Prepare backups

On the primary, create and verify backups with the CLI:

```bash
ishastra backup --db /var/lib/ishastra/ishastra.db --out /backups
ishastra backup --verify /backups/ishastra-<timestamp>.db
```

Transfer verified copies over an authenticated, encrypted channel to storage
available to the standby. Define retention and backup frequency yourself.
Protect the audit HMAC key and API secrets separately; maintain the signed
scope and public JWKS needed by the standby.

## Promote

Before promotion, use an independent infrastructure process to stop or fence
the primary and confirm it cannot accept writes. The local worker lease is not
a cross-host fencing mechanism.

On the standby, verify the chosen backup and then run:

```bash
ishastra standby-promote \
  --backup-dir /backups \
  --db-path /var/lib/ishastra/ishastra.db \
  --scope-file /etc/ishastra/scope.json
```

Start the application using the deployment's normal process manager. Check
`/api/ready`, verify the audit chain, and run a controlled authorized
assessment before routing users to the standby.

## Limits and failback

This is an operator-driven SQLite recovery helper, not a supported
high-availability service. There are no measured RTO/RPO guarantees, automatic
traffic changes, or protection against simultaneous independent writers.
Measure recovery time and data loss in a rehearsal before making any
commitment.

Do not point the recovered primary at a stale database. Preserve both copies,
select the authoritative data through an incident procedure, and restore the
chosen verified backup before returning traffic.

For PostgreSQL backup and recovery, use the
[backup](backup.md) and [restore](restore.md) runbooks.
