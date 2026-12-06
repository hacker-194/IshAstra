# Worker Security

Assessment jobs run in the configured queue worker (`ishastra worker`), a
long-lived service process. The former per-assessment Docker WorkerManager was
not connected to the production queue and has been removed. Isolation and
resource limits for the worker process are therefore deployment-managed.

External tool adapters require `ISHASTRA_GATEWAY_URL`. PostgreSQL queue
consumers issue short-lived capability tokens signed with the gateway key and
bind each token to the job, tenant, scope, policy, pinned destination, and
allowed tools. The gateway rejects invalid, expired, revoked, or non-running
job tokens. Compose tool execution is network-contained but shares the
API/queue process; per-assessment isolation requires Kubernetes Jobs.

The separate host firewall plan remains available; see
[Egress Enforcement](../architecture/EGRESS_ENFORCEMENT.md).
