# Backup runbook

This runbook covers operator-created backups for the supported single-host
PostgreSQL Compose deployment and for SQLite local or supervised pilot
installations. The repository does not configure a backup schedule, off-host
retention, or a recovery-time guarantee.

## PostgreSQL Compose deployment

Create a PostgreSQL custom-format dump from the deployment directory:

```bash
umask 077
docker compose exec -T postgres \
  pg_dump -U ishastra -Fc ishastra > ishastra.dump
```

Verify the archive before transferring it:

```bash
docker compose exec -T postgres pg_restore --list < ishastra.dump
```

Store a protected copy off-host. Back up the signed `scope.json` and public
JWKS, and preserve `.env` secrets separately in an approved secret manager.
Never put the private scope-signing key in the deployment backup.

Define backup frequency, encryption, access controls, retention, alerting, and
restore drills for your environment. The sample Compose deployment does not
automate those controls.

## SQLite local or pilot installation

Create and verify an application backup:

```bash
ishastra backup --db /var/lib/ishastra/ishastra.db --out ./backups
ishastra backup --verify ./backups/ishastra-<timestamp>.db
```

Keep the backup and audit HMAC key under separate access controls. Validate
the copy after it reaches the backup destination.

## Recovery

For PostgreSQL restoration, follow the
[restore runbook](restore.md). The SQLite
[standby promotion runbook](warm-standby-promotion.md) is not a PostgreSQL
recovery procedure. See [production deployment](../quickstart/production.md)
for the supported topology and limitations.
