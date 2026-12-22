# Runbook: High Database Connections

**Severity**: Warning
**Owner**: operator-defined

## Symptoms

- PostgreSQL connection count approaches `max_connections`
- API requests fail or slow down with connection errors

## Investigation

Connect to PostgreSQL with `psql` using the configured credentials:

```bash
psql -h "$SQL_HOST" -U "$SQL_ADMIN_USER" -d "$SQL_DB_NAME" -c \
  "SELECT count(*) FROM pg_stat_activity;"

psql -h "$SQL_HOST" -U "$SQL_ADMIN_USER" -d "$SQL_DB_NAME" -c \
  "SELECT state, count(*) FROM pg_stat_activity GROUP BY state;"

psql -h "$SQL_HOST" -U "$SQL_ADMIN_USER" -d "$SQL_DB_NAME" -c \
  "SELECT pid, now() - query_start AS duration, state, query
   FROM pg_stat_activity
   WHERE state <> 'idle' AND now() - query_start > interval '30 seconds';"
```

## Common causes

| Cause | Diagnosis | Fix |
|---|---|---|
| Pool size too high for the plan | Many idle connections | Lower `SQL_POOL_MAX` (default `20`, bounded `5–50`) |
| Long-running queries | Queries running > 30 seconds | Add indexes or optimize the query |
| Multiple writer instances | More connections than instances × pool size | Run one authoritative Node.js writer |
| PostgreSQL limits low | `max_connections` reached by other clients | Raise `max_connections` or use a pooler |

## Mitigation

1. Restart the IshAstra process after changing `SQL_POOL_MAX`.
2. Terminate only confirmed idle sessions after checking with the database
   owner:

   ```bash
   psql -h "$SQL_HOST" -U "$SQL_ADMIN_USER" -d "$SQL_DB_NAME" -c \
     "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
      WHERE state = 'idle' AND now() - state_change > interval '5 minutes';"
   ```

3. Verify recovery with `/api/ready` and the audit-chain check.

## Related

- [API down runbook](api-down.md)
- [Capacity planning](capacity-planning.md)
