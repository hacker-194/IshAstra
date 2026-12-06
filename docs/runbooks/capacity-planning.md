# Capacity planning

IshAstra has no validated general-purpose production throughput or concurrency
limits. Performance depends on the selected adapters, target behavior, network,
and host resources. Treat example workload sizes and benchmark results as
observations, not service guarantees.

The supported production baseline is a single host. Start with the sizing and
measurement guidance in [Scaling](scaling.md), then benchmark representative
authorized workloads before setting operational commitments.

Multi-host scaling, automatic failover, and Kubernetes autoscaling are not
supported. A durable PostgreSQL queue does not change that status. Assessment
tools are also not isolated in per-assessment containers. Production workers
do not issue gateway capability tokens; the Compose deployment therefore
blocks remote assessments rather than allowing direct target egress.

See [Production deployment](../quickstart/production.md) for the go-live
checklist and [known limitations](../operations/limitations.md) for the
current product boundaries.
