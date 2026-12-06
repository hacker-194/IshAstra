# Kubernetes deployment status

Kubernetes is **not a supported production topology** for this release. The
repository contains a Helm chart for development and evaluation, but CI lint
and render checks do not prove that the chart is safe for production, supports
multiple replicas, or provides high availability.

Do not enable autoscaling or run multiple API/worker replicas against a shared
database based on these manifests. There is no supported multi-node
failover/recovery procedure.

For the supported PostgreSQL deployment baseline, use the
[single-host Compose runbook](https://github.com/hacker-194/IshAstra/blob/main/deploy/single-host/README.md). For chart
syntax checks only, see the [Helm chart guide](helm.md).
