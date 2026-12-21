# Kubernetes deployment status

Kubernetes can run the **application tier** with multiple replicas, using the
`values-ha.yaml` overlay. The **data tier** (PostgreSQL and Redis) must have
its own failover.

The overlay sets 3 API replicas (HPA 3-12), 2 scheduler replicas with leader
election, and 3 worker replicas, all with PodDisruptionBudgets. The API and
worker are replica-safe: auth state and rate limits use Redis, the audit chain
is serialized in PostgreSQL, and job leases prevent two workers from running
one job. `helm template`, unit tests, and the PostgreSQL-backed
`tests/integration/test_failover.py` cover this coordination.

The chart does **not** provide database or cache failover. The bundled
PostgreSQL is a single primary, and the bundled Redis is replication without
automatic failover. Use a managed PostgreSQL and Redis, or an operator, and
point `ISHASTRA_DATABASE_URL` and `ISHASTRA_REDIS_URL` at them. No live
Kubernetes cluster failover test or data-tier failover test runs in CI.

See [multi-node high availability](../operations/multi-node-ha.md) for the
topology and the verification steps.

For the supported single-host baseline, use the
[single-host Compose runbook](https://github.com/hacker-194/IshAstra/blob/main/docs/quickstart/production.md). For chart
syntax checks only, see the [Helm chart guide](helm.md).
