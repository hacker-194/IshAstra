# Capacity planning

IshAstra has no validated general-purpose production throughput or concurrency
limits. Performance depends on the selected adapters, target behavior, network,
and host resources. Treat example workload sizes and benchmark results as
observations, not service guarantees.

The supported production baseline is a single host. Start with the sizing and
measurement guidance in [Scaling](scaling.md), then benchmark representative
authorized workloads before setting operational commitments.

Multi-host scaling, automatic failover, and Kubernetes autoscaling are not
supported. Assessment tools are not isolated in per-assessment containers, and
external scanner binaries must run inside a network boundary you control.

See [Production deployment](../quickstart/production.md) for the go-live
checklist and [known limitations](../operations/limitations.md) for the
current product boundaries.
