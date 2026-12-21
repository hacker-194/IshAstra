# Failover status and PostgreSQL HA

## Supported baseline

The default single-host Compose deployment has **no automated PostgreSQL
failover**. Do not treat it as highly available. If that host or database is
unavailable, keep affected services fenced and restore from a verified backup
with the [restore runbook](restore.md).

## Patroni profile (experimental)

`deploy/ha/postgres-patroni/` adds 3 etcd nodes, 3 Patroni/PostgreSQL nodes and
HAProxy:

- Write endpoint: port 5432 (HAProxy routes to the Patroni leader)
- Read endpoint: port 5433 (any replica/leader)
- Patroni REST API: port 8008

The Helm profile `deploy/helm/ishastra/values-ha-data.yaml` connects IshAstra
to an external HA write endpoint. It does not deploy etcd or Patroni itself.

### Manual drill

1. Copy `deploy/ha/postgres-patroni/.env.example` to `.env` in that directory
   and set the passwords, then start the profile with
   `docker compose -f deploy/ha/postgres-patroni/compose.yaml --env-file deploy/ha/postgres-patroni/.env up -d --build`.
2. Check `curl -s http://127.0.0.1:8008/cluster` and record the leader.
3. Kill the leader container.
4. Wait for a new leader in `/cluster`.
5. Confirm port 5432 accepts writes and `SELECT pg_is_in_recovery()` returns
   `f`.
6. Start the old node again; confirm it rejoins as a replica.
7. Run backups/PITR checks; this profile does not provide measured RTO/RPO.

### Automated test

```bash
PYTHONPATH=src python3 deploy/ha/postgres-patroni/failover_test.py
```

The test uses host ports 55432 (write), 55433 (read) and 58008 (API) by
default to avoid colliding with a local PostgreSQL on 5432. It runs the
owner-role migration before the least-privilege application role connects, so
it exercises the same migration/runtime role split as the deployment.

Result on 2026-12-20 in this repository environment (exit code 0):

```text
initial leader: patroni-1
claimed job once before failover
new leader: patroni-3
{
  "old_leader": "patroni-1",
  "new_leader": "patroni-3",
  "job_state": "completed",
  "retries": 2,
  "rows": 1,
  "attempts": [
    {"attempt": 1, "state": "orphaned"},
    {"attempt": 2, "state": "completed"}
  ]
}
```

No duplicate claim or duplicate completion was accepted: the job stayed one
row, the running claim was not removed on connection loss, and the new leader
reclaimed it after the 2-second visibility timeout.

### Limits

- This is an experimental single-host Docker profile, not a cross-host or
  multi-region deployment.
- No third-party audit, no 24-hour soak, and no measured RTO/RPO.
- Patroni/etcd consensus and network partitions are not verified by TLC; see
  the TLA+ model limits in `docs/scope-gate/tla-verification.md`.
- Clients must reconnect after leader promotion. The app-tier scheduler lease
  and queue behavior are covered by `tests/integration/test_failover.py` when a
  PostgreSQL test DSN is supplied.
