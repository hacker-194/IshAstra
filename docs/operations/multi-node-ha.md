# Multi-node high availability (experimental profiles)

**The supported PostgreSQL production baseline is single-host.** This chart
does not provide PostgreSQL or Redis failover. An experimental Patroni + etcd +
HAProxy Docker profile (`deploy/ha/postgres-patroni/`) passed an automated
leader-kill test on one host; see the [failover runbook](../runbooks/failover.md).
It is not a production-certified or cross-host HA guarantee. The app-tier
replication overlay below is also experimental and needs an operator-supplied
HA data tier.

Use the `values-ha.yaml` overlay on top of the production profile:

```bash
helm upgrade --install ishastra deploy/helm/ishastra \
  -f deploy/helm/ishastra/values-prod.yaml \
  -f deploy/helm/ishastra/values-ha.yaml
```

## Experimental app-tier topology

| Component | Replicas | Coordination |
|-----------|----------|--------------|
| API | 3 (HPA 3-12) | Stateless. Auth-flow state and rate limits use Redis. The audit chain is serialized with `pg_advisory_xact_lock`. PodDisruptionBudget keeps 2 available. |
| Scheduler | 2 | Leader election through PostgreSQL advisory leases. Exactly one replica runs scheduled jobs; the second is a hot standby that takes the lease when the leader stops. |
| Worker | 3 (HPA 3-30) | Job leases with fencing tokens. Queue claims use `FOR UPDATE SKIP LOCKED`, so two workers cannot claim one job. |

The production profile also sets pod anti-affinity and topology spread, so
replicas land on different nodes and zones. The API and worker pods do not
mount the shared ReadWriteOnce claim, so a replica on another node can start.

## Patroni data-tier profile (experimental)

`deploy/ha/postgres-patroni/compose.yaml` runs 3 etcd nodes, 3 Patroni/PostgreSQL
nodes and HAProxy. The write endpoint is port 5432 (leader), the read endpoint
is 5433, and the Patroni API is 8008. The checked-in failover test started a
3-member cluster, claimed a queued job, killed the leader and showed the new
leader reclaimed and completed the single job once (`orphaned` -> `completed`,
`rows=1`). Limits: one Docker host, no cross-host or network-partition test, no
24-hour soak, no measured RTO/RPO, and no third-party audit. The Helm
`values-ha-data.yaml` profile points IshAstra at an external HA write endpoint;
it does not deploy etcd or Patroni.

## Required data tier

- **PostgreSQL with automatic failover** (a managed service or an operator)
  reachable at `ISHASTRA_DATABASE_URL`.
- **Redis with automatic failover** reachable at `ISHASTRA_REDIS_URL`, because
  rate limiting and auth-flow state use it.

Point the chart at those services by disabling the bundled charts and
supplying the connection secrets:

```yaml
postgresql:
  enabled: false
redis:
  enabled: false
```

### Supabase PostgreSQL

Supabase provides managed PostgreSQL with its own failover, backups, and
point-in-time recovery. It does not provide Redis. Use the
`values-supabase.yaml` overlay: it disables the bundled PostgreSQL chart,
turns off the file backup CronJob, and sets `queue.mode: postgres`.

Create the database Secret first. The chart never creates external Secrets:

```bash
kubectl create secret generic supabase-database \
  --from-literal=database-url='postgresql://postgres.<ref>:<password>@aws-0-<region>.pooler.supabase.com:5432/postgres?sslmode=require'
```

Use the direct or session-pooled connection (port 5432). Do not use
transaction pooling (port 6543): leader election uses session-level advisory
locks, which transaction pooling breaks. Then run migrations once and install:

```bash
kubectl run ishastra-migrate --rm -i --restart=Never \
  --image=ghcr.io/hacker-194/ishastra-platform:4.0.2 \
  --overrides='{"apiVersion":"v1","spec":{"containers":[{"name":"ishastra-migrate","image":"ghcr.io/hacker-194/ishastra-platform:4.0.2","args":["migrate"],"env":[{"name":"ISHASTRA_ENV","value":"development"},{"name":"ISHASTRA_DATABASE_URL","valueFrom":{"secretKeyRef":{"name":"supabase-database","key":"database-url"}}}]}]}}'

helm upgrade --install ishastra deploy/helm/ishastra \
  -f deploy/helm/ishastra/values-prod.yaml \
  -f deploy/helm/ishastra/values-ha.yaml \
  -f deploy/helm/ishastra/values-supabase.yaml
```

The overlay sets `externalDatabase.secretName: supabase-database`. For more
than one API replica you still need a shared Redis: keep the bundled chart
(`redis.enabled: true`, the overlay default) or point
`externalRedis.secretName` at an external Redis Secret. The chart refuses to
render multiple API replicas with neither.

The bundled PostgreSQL chart is a single primary. The bundled Redis chart is
replication without automatic failover. Neither is an HA data tier.

## Not supported

- Automatic database failover from this chart; it only connects to an external
  HA endpoint.
- Measured failover time, RTO, or RPO.
- A live Kubernetes pod-deletion test or a cross-host data-tier failover test.
  The app-tier coordination is tested against PostgreSQL in CI
  (`tests/integration/test_failover.py`): a standby scheduler takes the leader
  lease after the leader stops renewing, and a job held by a killed worker is
  reclaimed after its visibility timeout. The Patroni failover test is a local
  Docker script, not a CI job. Replica placement is checked by `helm template`.

## Verify a deployment

```bash
kubectl get deploy,pdb,hpa -n ishastra
kubectl get pods -o wide -n ishastra     # replicas on different nodes
```

Then do these checks:

1. `/api/ready` answers on each API pod.
2. Delete the scheduler leader pod. The standby takes the lease and scheduled
   jobs continue.
3. Delete one worker pod during a job. The lease expiry lets another worker
   reclaim the job.

## Recovery

For the data tier, use the provider's or operator's backup and restore
procedure. The SQLite
[`warm standby runbook`](../runbooks/warm-standby-promotion.md) does not apply
to PostgreSQL. No PostgreSQL RTO or RPO is claimed.

For product limitations and the production checklist, see
[Production deployment](../quickstart/production.md) and
[Limitations](limitations.md).
