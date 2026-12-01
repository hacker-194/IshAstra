# Multi-node HA

IshAstra's application tier runs active-active. The only single-instance
components are the databases, and those are expected to be supplied as HA
services rather than run from this chart.

## Topology

```text
                    ┌──────────────┐
   clients ────────▶│ Ingress / LB │
                    └──────┬───────┘
             ┌─────────────┼─────────────┐
             ▼             ▼             ▼
          API pod       API pod       API pod        (stateless, 3+)
             └─────────────┼─────────────┘
                           ▼
                 Redis Streams (consumer group)
                           │
             ┌─────────────┼─────────────┐
             ▼             ▼             ▼
         Worker pod    Worker pod    Worker pod     (3+, share one group)
                           │
                           ▼
                 HA PostgreSQL (external)
                           ▲
             ┌─────────────┼─────────────┐
             ▼             ▼             ▼
       Scheduler pod  Scheduler pod  (leader election: one active)
```

## Required external services

- **PostgreSQL** with automatic failover (managed service, Patroni, or
  equivalent). This chart does not provide database HA and cannot fail over a
  single PostgreSQL pod.
- **Redis** with persistence and replication (managed service, Sentinel, or
  cluster). Streams are the work queue; losing Redis loses queued work unless it
  is persisted and replicated.

Put `ISHASTRA_DATABASE_URL` and `ISHASTRA_REDIS_URL` in the release Secret and
do not enable the bundled single-instance databases.

## Install

```bash
helm upgrade --install ishastra ./deploy/helm/ishastra \
  -f ./deploy/helm/ishastra/values-prod.yaml \
  -f ./deploy/helm/ishastra/values-ha.yaml
```

The profile sets three API and worker replicas, two scheduler replicas, and
PodDisruptionBudgets that keep a majority available during drains.

## What coordinates the replicas

| Component | Coordination |
|-----------|--------------|
| API | None needed: no in-memory sessions; auth is derived from the API key or OIDC token on each request. Rate limits use Redis when configured. |
| Workers | Redis consumer group `ishastra-workers`: each stream entry is delivered to one consumer, then acknowledged after the job finishes. A crashed consumer's pending entry is claimed after the visibility timeout (`ISHASTRA_PG_QUEUE_VISIBILITY_SECONDS` for the PostgreSQL queue). |
| Scheduler | `distributed_leases` table and fencing tokens in PostgreSQL (`src/ishastra/core/scheduler.py`); one leader schedules, followers wait for the lease to expire and take over. |
| Scope | Managed mode reads tenant policies from PostgreSQL. Global mode reads the signed scope file mounted into every pod, so all replicas see the same authorization record. |

The PostgreSQL queue mode (`queue.mode: postgres`) is an alternative to Redis:
workers claim rows with `FOR UPDATE SKIP LOCKED` and recover expired claims on
start. Use it when you prefer to run one fewer stateful service.

## Failure behaviour

- **API pod dies:** the load balancer removes it; requests retry against another
  replica. No job state lives in the pod.
- **Worker dies mid-job:** the job stays pending in the consumer group. After the
  visibility timeout another worker claims it; the database claim keeps it
  exactly-once if the first worker had already recorded completion.
- **Scheduler leader dies:** a follower acquires the lease after its TTL
  (30 seconds) and resumes scheduling. A missed interval is not backfilled.
- **PostgreSQL fails over:** API and workers reconnect through their pools. The
  audit chain and job claims live in the database, so they survive the failover.
- **Redis fails over:** unacknowledged entries are redelivered if the replacement
  has the stream data. Persist and replicate Redis to make this real.

## Verification

Render the profile before deploying:

```bash
helm template ishastra ./deploy/helm/ishastra \
  -f ./deploy/helm/ishastra/values-prod.yaml \
  -f ./deploy/helm/ishastra/values-ha.yaml | kubectl apply --dry-run=server -f -
```

Check that the scheduler reports one leader and followers:

```bash
kubectl logs -l app.kubernetes.io/component=scheduler | grep -i leader
```

Check that workers joined the same consumer group:

```bash
redis-cli XINFO GROUPS ishastra:assessments
```

## Limits

- The repository does not run a multi-node chaos test. Replica counts and the
  coordination mechanisms are tested at the queue and lease layers; combined
  node-loss testing is an operational exercise.
- Database and Redis HA are external responsibilities, not features of this
  chart.
- The in-process and SQLite queue modes are single-node only.
