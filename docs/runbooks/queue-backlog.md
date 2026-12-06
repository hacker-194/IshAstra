# Runbook: Assessment queue backlog

This runbook covers persistent queue modes. The in-process queue is lost on
restart. The supported production deployment uses a single host; queue support
does not imply a supported multi-host or autoscaling topology.

## Diagnose

1. Identify `ISHASTRA_QUEUE_MODE` and the configured queue backend. Check API
   and worker logs for connection failures, unacknowledged work, or repeated
   job errors.
2. Record affected job IDs and inspect their state with
   `GET /api/assess/{job_id}`. Check whether jobs are queued, running, completed,
   or failed before considering a retry.
3. Check worker health, resource pressure, database connectivity, and (for
   `redis-streams`) Redis connectivity using the operator's deployment tools.
4. Use the application's `/metrics` endpoint if enabled. Compare queue depth,
   worker activity, and job completion rates over time rather than relying on
   one threshold in isolation.

## Recover

- Restore connectivity to the configured backend and confirm workers resume
  processing.
- Review failed job details and logs before retrying. Avoid bulk resubmission:
  retries can duplicate assessment work.
- Do not delete queue records or change Redis consumer groups without
  preserving affected job IDs and following the backend operator's recovery
  procedure.
- Do not add replicas or enable autoscaling as an immediate mitigation. The
  documented production topology is single-host; changing worker concurrency
  or topology requires capacity and concurrency testing.

See [Job orchestration architecture](../architecture/jobs.md),
[Docker Compose deployment](../deployment/docker-compose.md), and
[Redis troubleshooting](./redis-issues.md).
