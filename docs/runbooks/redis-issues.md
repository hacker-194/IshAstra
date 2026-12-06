# Redis troubleshooting

Redis is optional. The documented single-host PostgreSQL Compose deployment
does not include a Redis service, and this repository does not provide a
Redis HA, failover, or Kubernetes Redis operations runbook.

IshAstra uses Redis for the optional `redis-streams` job queue and for
cross-worker rate limiting. Redis configuration uses `ISHASTRA_REDIS_URL`;
`ISHASTRA_QUEUE_MODE=redis-streams` selects the Redis Streams queue.

## Diagnose

1. Check the Redis provider or service's own health dashboard and confirm that
   the configured URL is reachable from each IshAstra process that uses Redis.
2. Check API and worker logs for Redis connection, authentication, and queue
   errors. For a Redis Streams queue, inspect the affected job's state through
   the normal job status endpoint and review the dedicated worker logs.
3. If `ISHASTRA_REDIS_REQUIRED=1` is set, Redis unavailability prevents startup.
   With multiple API workers, Redis-backed rate limiting is required; do not
   treat an in-memory fallback as equivalent shared enforcement.
4. Confirm service-side persistence, retention, access controls, and backup
   settings with the Redis operator. These are not configured by the supported
   Compose deployment.

## Recover

- Restore Redis connectivity using the provider's documented procedure, then
  verify the API and worker recover before resubmitting work.
- Do not flush streams, delete keys, or change consumer groups as a first-line
  fix; these actions can discard queued or rate-limit state.
- If queued jobs remain stuck after Redis recovers, capture relevant logs and
  job IDs, then follow the operator's Redis Streams recovery procedure. Do not
  claim automatic failover or exactly-once execution.
- For the supported deployment baseline and its operational limits, see
  [Docker Compose deployment](../deployment/docker-compose.md) and
  [Job orchestration architecture](../architecture/jobs.md).
