# Database Restore Runbook

This runbook covers restoring the IshAstra database from a verified backup. The same process applies to disaster recovery, warm standby promotion, and point-in-time recovery.

## Prerequisites

- Verified backup file (SQLite `.db` or PostgreSQL `pg_dump` custom archive)
- Target database server (PostgreSQL 16+ for PostgreSQL backups, or SQLite 3.35+)
- `ishastra` CLI available (for `standby-promote`)
- Audit chain HMAC key (required to verify the restored audit chain)

---

## 1. Verify the Backup First

**Never restore an unverified backup.**

```bash
# SQLite backup
ishastra backup --verify ./backups/ishastra-20261124T120000Z.db

# PostgreSQL backup
ishastra backup --verify ./backups/ishastra-20261124T120000Z.dump
```

The verification checks:
- Schema version matches expected migrations
- All required tables exist
- Audit chain has entries (non-empty)
- File is not empty/corrupt

---

## 2. SQLite Restore (Single-Host / Development)

```bash
# 1. Stop the API and workers
docker compose -f deploy/single-host/compose.yaml down

# 2. Replace database file with verified backup
cp ./backups/ishastra-20261124T120000Z.db /var/lib/ishastra/ishastra.db

# 3. Restart services
docker compose -f deploy/single-host/compose.yaml up -d

# 4. Verify readiness
curl -s http://localhost:8000/api/ready | jq .
```

**Startup behavior**: On startup, the application re-checks the audit chain. If verification fails, the service will not become ready.

---

## 3. PostgreSQL Restore (Production / HA)

### Option A: Using `ishastra standby-promote` (Recommended)

This is the complete warm standby promotion workflow that:
1. Verifies the latest backup
2. Restores the database
3. Takes the exclusive worker lease (prevents split-brain)
4. Runs readiness checks (audit chain, scope, API keys)
5. Reports RTO timing

```bash
# Dry run (verification only)
ishastra standby-promote \
  --backup-dir ./backups \
  --db-path "postgresql://user:pass@host:5432/ishastra" \
  --scope-file ./scope.json \
  --dry-run

# Full promotion
ishastra standby-promote \
  --backup-dir ./backups \
  --db-path "postgresql://user:pass@host:5432/ishastra" \
  --scope-file ./scope.json
```

**Output** includes per-step timing in milliseconds and a summary:
```
Backup used: ./backups/ishastra-20261124T120000Z.dump
Database restored to: postgresql://user:pass@host:5432/ishastra
Lease path: /tmp/ishastra-worker-lease-...
Readiness: {"audit_chain": {"ok": true}, "scope": {"ok": true}, "api_keys": {"admin_count": 1}}
Timings (ms): {"verify_backup_ms": 1200, "restore_ms": 4500, "acquire_lease_ms": 50, "readiness_checks_ms": 800, "total_ms": 6550}
RTO: 6550ms
```

### Option B: Manual `pg_restore`

```bash
# 1. Create a fresh database (or drop/recreate)
psql "postgresql://admin:pass@host:5432/postgres" -c "DROP DATABASE IF EXISTS ishastra_restore;"
psql "postgresql://admin:pass@host:5432/postgres" -c "CREATE DATABASE ishastra_restore;"

# 2. Restore from pg_dump custom archive
pg_restore \
  --clean \
  --if-exists \
  --no-owner \
  --no-acl \
  --dbname=ishastra_restore \
  ./backups/ishastra-20261124T120000Z.dump

# 3. Verify schema version and audit chain
psql "postgresql://user:pass@host:5432/ishastra_restore" -c "SELECT * FROM schema_version;"
psql "postgresql://user:pass@host:5432/ishastra_restore" -c "SELECT COUNT(*) FROM audit_chain;"

# 4. Update ISHASTRA_DATABASE_URL to point to the restored database
# 5. Restart API and workers
```

---

## 4. Point-in-Time Recovery (PITR)

For RPO < backup interval, use `ishastra dr pitr` which combines:
- Base backup (periodic `pg_basebackup`)
- WAL archiving (continuous `archive_command`)

```bash
# Create base backup (run periodically, e.g., daily)
ishastra dr pitr backup \
  --db-url "postgresql://user:pass@host:5432/ishastra" \
  --backup-dir ./pitr-backups

# Restore to a specific point in time
ishastra dr pitr restore \
  --db-url "postgresql://user:pass@host:5432/ishastra" \
  --backup-dir ./pitr-backups \
  --target-time "2026-11-24 14:30:00+00"
```

**Requirements**:
- PostgreSQL `archive_mode = on`
- `archive_command` configured to ship WAL to durable storage
- `wal_level = replica` or higher
- Base backup frequency defines maximum RPO

---

## 5. Post-Restore Verification

After any restore, verify:

```bash
# 1. Health and readiness
curl -s http://localhost:8000/api/health | jq .
curl -s http://localhost:8000/api/ready | jq .

# 2. Audit chain integrity
curl -s -H "Authorization: Bearer $ADMIN_KEY" \
  http://localhost:8000/api/audit/verify | jq .

# 3. Scope configuration
curl -s -H "Authorization: Bearer $ADMIN_KEY" \
  http://localhost:8000/api/scope | jq .

# 4. Active admin keys
curl -s -H "Authorization: Bearer $ADMIN_KEY" \
  http://localhost:8000/api/admin/api-keys | jq '.[] | select(.admin==true and .active==true)'

# 5. Run a test assessment (loopback only)
ishastra assess --target http://127.0.0.1:8080 --profile web --scope-file ./scope.json
```

---

## 6. Rollback a Migration (Forward-Only Strategy)

**Migrations are forward-only in production.** To "rollback" a schema change:

### For In-Code Migrations (Current Approach)

The project uses in-code migrations in `src/ishastra/core/store.py` (`MIGRATIONS` and `MIGRATIONS_PG` lists). Each migration is a tuple of `(version, sql)`.

To reverse a migration:

1. **Create a new migration** that undoes the change:

```python
# In store.py, add to MIGRATIONS and MIGRATIONS_PG:
(
    32,  # Next version number
    """
    -- Reverse migration 31: Remove org_id from jobs
    ALTER TABLE jobs DROP COLUMN IF EXISTS org_id;
    DROP INDEX IF EXISTS jobs_by_org;
    """,
),
```

2. **Deploy the new code** — the migration runs automatically on startup.

3. **Verify** — check `/api/ready` and run tests.

### Never Edit Applied Migrations

- Migrations in `MIGRATIONS`/`MIGRATIONS_PG` are immutable once deployed
- Editing a migration that has already run causes schema drift
- Always add a new migration with the next version number

---

## 7. Migration Safety Checklist

Before deploying a migration:

- [ ] Migration has both UP (the change) and DOWN (documented reversal as a new migration)
- [ ] No full table locks on large tables (use `CREATE INDEX CONCURRENTLY` for PG)
- [ ] New columns are nullable or have defaults (never `NOT NULL` without default)
- [ ] Indexes created concurrently for PostgreSQL
- [ ] Data backfill is a separate migration from schema change
- [ ] Tested against a copy of production data (use `ishastra backup` + restore to test)
- [ ] Rollback plan documented (the "DOWN" migration)

---

## 8. Emergency Contacts

| Role | Contact |
|------|---------|
| Primary on-call | See `MAINTAINERS.md` |
| Database admin | See `MAINTAINERS.md` |
| Security team | `security@ishastra.example.com` |

---

## 9. Related Documentation

- `docs/operations/backup-and-recovery.md` — Backup procedures
- `docs/operations/multi-node-ha.md` — HA topology and failover drills
- `src/ishastra/core/standby.py` — Standby promotion implementation
- `src/ishastra/core/store.py` — In-code migration definitions