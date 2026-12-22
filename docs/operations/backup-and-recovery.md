# Backup and recovery

The supported PostgreSQL production baseline is a single host. Operators are
responsible for backup scheduling, off-host storage, retention, restore tests,
and recovery objectives; the repository does not provide an automated
PostgreSQL standby or failover service.

## Create and verify a backup

Take a custom-format `pg_dump` archive and verify it:

```bash
umask 077
pg_dump -h "$SQL_HOST" -U "$SQL_ADMIN_USER" -d "$SQL_DB_NAME" -Fc -f ishastra.dump
pg_restore --list ishastra.dump
```

In the example Compose stack:

```bash
docker compose -f examples/docker-compose.postgres.yml exec -T postgres \
  pg_dump -U ishastra -Fc ishastra > ishastra.dump
```

Protect and store the verified copy off-host. Store `.env` secrets in a secret
manager and keep signing keys separate from the database backup.

## Restore

Stop application writers, restore the archive into the intended database with
`pg_restore`, and start the service again. See the detailed
[restore runbook](../runbooks/restore.md).

## Recovery objectives

RTO/RPO depend on operator-managed backup frequency, storage, service
reprovisioning, and restore performance. This repository does not claim
measured PostgreSQL RTO/RPO or automatic failover. Define objectives and
rehearse a restore before relying on them.

See [backup](../runbooks/backup.md),
[disaster recovery](../runbooks/disaster-recovery.md), and
[production deployment](../quickstart/production.md).
