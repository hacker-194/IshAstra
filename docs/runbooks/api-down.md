# Runbook: IshAstra API Down

**Severity**: Critical
**Owner**: operator-defined

## Symptoms

- `GET /api/health` returns 5xx or times out
- Users report the web console or API is unreachable

## Investigation

1. Check the process or container state and recent logs:

   ```bash
   # Native deployment
   journalctl -u ishastra --tail=100
   # Docker Compose
   docker compose ps
   docker compose logs --tail=100 ishastra
   ```

2. Check liveness and readiness directly:

   ```bash
   curl -sS http://127.0.0.1:3000/api/health
   curl -sS http://127.0.0.1:3000/api/ready
   ```

3. Confirm PostgreSQL is reachable when `SQL_*` variables are set. `/api/ready`
   returns `ready: false` if database hydration fails.
4. Confirm the scope file (`ISHASTRA_SCOPE_FILE`) exists and is readable.
5. Check host disk space, memory pressure, and reverse-proxy logs.

## Common causes

| Cause | Diagnosis | Fix |
|---|---|---|
| Database unavailable | `/api/ready` fails; logs show SQL errors | Restore PostgreSQL connectivity and restart the process |
| Missing scope file | Startup error or scope denied | Restore the scope file and restart |
| Invalid JSON config | Startup error in logs | Fix `firebase-config.json` or `.env` syntax |
| Port conflict | Process exits immediately | Stop the conflicting service or change `PORT` |
| Reverse proxy error | API reachable locally but not publicly | Check proxy upstream and TLS certificate |

Restart the process or container after fixing the cause:

```bash
docker compose restart ishastra
```

## Verify recovery

```bash
curl -fsS http://127.0.0.1:3000/api/health
curl -fsS http://127.0.0.1:3000/api/ready
curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  http://127.0.0.1:3000/api/audit/verify
```

## Related

- [Monitoring](../deployment/monitoring.md)
- [DB connections runbook](db-connections.md)
- [Restore runbook](restore.md)
