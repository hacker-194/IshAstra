# Helm chart (experimental)

The repository includes a Helm chart, but Kubernetes is not a supported
production topology. Chart linting and rendering do not establish safe
multi-replica operation, workload isolation, or high availability. Do not
expose an installation to production traffic based only on these manifests.

The supported PostgreSQL baseline is the
[single-host Compose deployment](https://github.com/hacker-194/IshAstra/blob/main/docs/quickstart/production.md).

## Validate chart changes

```bash
helm lint deploy/helm/ishastra
helm template ishastra deploy/helm/ishastra \
  -f deploy/helm/ishastra/values-prod.yaml
```

These commands validate chart syntax and rendered resources only. They are not
deployment instructions or runtime acceptance tests. Keep replicas and
autoscaling disabled in experimental environments.
