# Restore runbook

Use this procedure for the supported single-host PostgreSQL deployment. Test it
against a disposable recovery environment before relying on it. This project
does not define or guarantee an RTO or RPO.

## Before restoring

1. Select the intended backup and confirm that it is readable:

   ```bash
   pg_restore --list ishastra.dump
   ```

2. Confirm that the dump is from the intended deployment and that you have the
   required database-owner credentials and matching `.env` secrets.
3. Confirm the target database is the one you intend to replace. A restore with
   `--clean` removes existing objects in that database.
4. Stop the API so it cannot write during recovery:

   ```bash
   docker compose stop ishastra
   ```

## Restore PostgreSQL

Restore the custom-format dump directly or through the example Compose
database container:

```bash
docker compose -f examples/docker-compose.postgres.yml exec -T postgres \
  pg_restore --clean --if-exists --exit-on-error --no-owner --no-acl \
  -U ishastra -d ishastra < /secure/path/ishastra.dump
```

Do not continue after a non-zero restore exit code. Inspect the error and
restore into a clean database if necessary.

Restore the matching scope file and `.env` values from the secret manager.
Keep signing keys in your secret store, not in an unprotected archive.

Start the service and verify readiness:

```bash
docker compose up -d ishastra
docker compose ps
curl -fsS http://127.0.0.1:3000/api/ready
```

Verify the audit chain (`GET /api/audit/verify`) and run a controlled,
authorized smoke assessment before returning the deployment to service. Record
the backup identifier, restore result, and any observed data loss.

## Recovery objectives

Backup frequency, off-host replication, retention, recovery time, and
acceptable data loss are operator-defined and must be measured in a restore
drill. The repository does not provide automatic PostgreSQL standby promotion
or multi-host failover.

Related: [backup runbook](backup.md),
[production deployment](../quickstart/production.md), and
[known limitations](../operations/limitations.md).
