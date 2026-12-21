# Restore runbook

Use this procedure for the supported single-host PostgreSQL Compose
deployment. Test it against a disposable recovery environment before relying
on it. This project does not define or guarantee an RTO or RPO.

## Before restoring

1. Select the intended backup and confirm that it is readable:

   ```bash
   pg_restore --list ishastra.dump
   ```

2. Confirm that the dump is from the intended deployment and that you have the
   required database-owner credentials and matching application secrets.
3. Ensure the target database is the one you intend to replace. A restore with
   `--clean` removes existing objects in that database.
4. Stop the API, worker, and gateway so they cannot write during recovery:

   ```bash
   docker compose stop ishastra worker gateway
   ```

## Restore PostgreSQL

From `deploy/single-host`, stream the custom-format dump into the PostgreSQL
container:

```bash
docker compose exec -T postgres \
  pg_restore --clean --if-exists --exit-on-error --no-owner --no-acl \
  -U ishastra -d ishastra < /secure/path/ishastra.dump
```

If the database is newly provisioned, confirm that the restore role has
permission to create the required objects. Do not continue after a non-zero
restore exit code; inspect the error and restore into a clean database if
necessary.

Restore the matching signed scope and public JWKS files from their protected
copies. Restore `.env` values from the secret manager rather than from an
unprotected archive. Keep the scope-signing private key off the application
host.

Start the services and verify readiness:

```bash
docker compose up -d ishastra worker gateway caddy
docker compose ps
curl -fsS https://your-host/api/ready
```

Verify the audit chain and perform a controlled, authorized smoke assessment
before returning the deployment to service. Record the backup identifier,
restore result, and any observed data loss.

## SQLite installations

SQLite restore is for local use and supervised single-process pilots, not the
documented production baseline. Stop all processes that can write to the
database, preserve the current database for investigation, restore a verified
backup using the SQLite backup workflow, and validate readiness and the audit
chain before accepting work. Do not use the SQLite
[standby promotion command](warm-standby-promotion.md) to restore PostgreSQL.

## Recovery objectives

Backup frequency, off-host replication, retention, recovery time, and
acceptable data loss are operator-defined and must be measured in a restore
drill. The repository does not provide automatic PostgreSQL standby promotion
or multi-host failover.

Related: [backup runbook](backup.md),
[production deployment](../quickstart/production.md), and
[known limitations](../operations/limitations.md).
