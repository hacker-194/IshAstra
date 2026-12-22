# Schema & Database Migrations

IshAstra manages its PostgreSQL schema in TypeScript using **Drizzle ORM** (`src/db/schema.ts` and `src/db/drizzle.config.ts`).

## Core Tables (`src/db/schema.ts`)

| Table | Purpose |
|---|---|
| `users` | Authenticated operator accounts (`uid`, `email`, `display_name`, `role`, timestamps) |
| `workspace_state` | Singleton JSONB configuration (`platform_settings`, `mfa_state`, `compliance_reports`, `active_scope`) |
| `workspace_records` | Tenant collections keyed by `(collection, record_id)` |
| `audit_entries` | Immutable hash-chained audit ledger (`seq`, `entry_id`, `prev_hash`, `chain_hash`, JSONB `payload`) |
| `revoked_permit_ids` | Persistent Safe-Harbor permit kill-switch revocation IDs |

## Pushing Schema Changes

Configure PostgreSQL credentials (`SQL_HOST`, `SQL_DB_NAME`, `SQL_USER`, `SQL_PASSWORD`, `SQL_ADMIN_USER`, `SQL_ADMIN_PASSWORD`) and push schema changes before booting updated code:

```bash
# 1. Take a pre-upgrade custom-format PostgreSQL backup
pg_dump -h "$SQL_HOST" -U "$SQL_ADMIN_USER" -d "$SQL_DB_NAME" -Fc -f ishastra-pre-upgrade.dump

# 2. Push Drizzle schema updates
npx drizzle-kit push --config=src/db/drizzle.config.ts --force

# 3. Verify readiness & audit integrity after startup
curl -fsS http://127.0.0.1:3000/api/ready
```

## Notes

- All queries in `src/db/store.ts` are parameterized Drizzle operations (`pg.Pool`, `SQL_POOL_MAX` default 20).
- When `SQL_*` environment variables are blank, IshAstra starts cleanly in in-memory local preview mode without touching a database.
