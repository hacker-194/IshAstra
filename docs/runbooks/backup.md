# Backup runbook

This runbook covers operator-created PostgreSQL backups for the supported
single-host deployment. The repository does not configure a backup schedule,
off-host retention, or a recovery-time guarantee.

## PostgreSQL backup

Take a custom-format dump from a PostgreSQL client or the Compose database
container:

```bash
umask 077

# Direct connection
pg_dump -h "$SQL_HOST" -U "$SQL_ADMIN_USER" -d "$SQL_DB_NAME" -Fc -f ishastra.dump

# Or the example Compose database container
docker compose -f examples/docker-compose.postgres.yml exec -T postgres \
  pg_dump -U ishastra -Fc ishastra > ishastra.dump
```

Verify the archive before transferring it:

```bash
pg_restore --list ishastra.dump
```

Store a protected copy off-host. Back up `.env` secrets separately in an
approved secret manager, and keep `firebase-config.json` and the scope file
with your deployment configuration. Define backup frequency, encryption,
access controls, retention, alerting, and restore drills for your environment.

## Recovery

For PostgreSQL restoration, follow the [restore runbook](restore.md). See the
[production deployment guide](../quickstart/production.md) for the supported
topology and limitations.
