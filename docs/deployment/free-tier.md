# Free-tier deployment

IshAstra does not maintain or validate a provider-specific free-tier
deployment recipe. Provider pricing, quotas, availability, account rules, and
networking can change independently of this project. A zero-cost plan is not a
production-readiness guarantee.

Free-tier environments may be used for evaluation or supervised pilots. Before
using one, independently verify persistent storage, TLS, access controls,
secret handling, backup and restore, resource limits, and the provider's
acceptable-use terms. Do not expose an instance to untrusted users or run
production workloads based only on this guide.

The supported deployment baseline is the
[single-host PostgreSQL Compose deployment](./docker-compose.md). It does not
provide multi-host high availability or automatic failover. Redis is optional
and is not part of that Compose stack.
