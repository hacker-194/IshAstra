# Backup and recovery

The supported PostgreSQL production baseline is a single host. Operators are
responsible for backup scheduling, off-host storage, retention, restore tests,
and recovery objectives; the repository does not provide an automated
PostgreSQL standby or failover service.

## Create and verify a backup

The CLI can write a verified SQLite snapshot or PostgreSQL `pg_dump` archive:

```bash
ishastra backup --db "$ISHASTRA_DATABASE_URL" --out ./backups
ishastra backup --verify ./backups/ishastra-<timestamp>.dump
```

In the Compose deployment, a database-owner dump can also be created from
`deploy/single-host`:

```bash
docker compose exec -T postgres pg_dump -U ishastra -Fc ishastra > ishastra.dump
pg_restore --list ishastra.dump
```

Protect and store the verified copy off-host. Back up the signed scope and
public JWKS; store `.env` values in a secret manager and keep the private scope
signing key separate.

## Restore

For PostgreSQL, stop application writers and restore the archive into the
intended database with `pg_restore`; see the detailed
[restore runbook](../runbooks/restore.md). For SQLite local or supervised
single-process pilots, verify the backup before restoring and keep the
application stopped during the operation.

The `ishastra dr pitr` command is an experimental PostgreSQL base-backup and
recovery helper. It does not configure or validate your server's WAL archiving,
replication, storage, or promotion policy. Do not treat it as a tested
production point-in-time recovery service without validating the full
configuration and recovery path with your PostgreSQL operator.

The `ishastra standby-promote` helper is SQLite-only. It does not provide
PostgreSQL recovery or cross-host fencing.

## Recovery objectives

RTO/RPO depend on operator-managed backup frequency, storage, service
reprovisioning, and restore performance. This repository does not claim
measured PostgreSQL RTO/RPO or automatic failover. Define objectives and
rehearse a restore before relying on them.

See [backup](../runbooks/backup.md),
[disaster recovery](../runbooks/disaster-recovery.md), and
[production deployment](../quickstart/production.md).
