# Monitoring and observability

IshAstra exposes Prometheus metrics, structured logs, and optional OpenTelemetry
traces. The repository's monitoring stack is in `deploy/monitoring/`.

## Metrics endpoint

The API serves metrics at `/api/metrics`. It requires an admin API key. It is
not served on an unauthenticated `/metrics` path.

```bash
curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  http://localhost:8000/api/metrics
```

## Included monitoring assets

- `deploy/monitoring/prometheus.yml`: scrapes `/api/metrics` with a bearer token
  file, plus node-exporter, Prometheus, Alertmanager, and Grafana.
- `deploy/monitoring/alerting.yml`: alerts for queue backlog, job latency,
  adapter errors, auth failures, audit chain, HTTP errors, rate limits,
  database pool, webhooks, and service health.
- `deploy/monitoring/alertmanager.yml`: email, Slack, and PagerDuty routing.
- `deploy/monitoring/grafana/dashboards/`: overview, job latency, adapter
  success rates, queue depth, tenant throughput, error rates, tenant isolation,
  and scope gate dashboards.
- `deploy/monitoring/kubernetes/`: Kubernetes manifests for the same stack.
- `deploy/helm/ishastra/templates/grafana-dashboard.yaml`: Helm-managed overview
  dashboard.
- `deploy/helm/ishastra/templates/cost-monitoring.yaml`: optional cost
  dashboards and rules. Some of their metric names are not exported by
  `src/ishastra/metrics.py`; treat them as optional templates and check queries
  before enabling them.

The root `docker-compose.yml` starts Prometheus (`127.0.0.1:9090`), Grafana
(`127.0.0.1:3000`), Jaeger (`127.0.0.1:16686`), and Alertmanager
(`127.0.0.1:9093`). See the root `docker-compose.yml` for the service
definitions.

## Exported metrics

Every metric below is defined in `src/ishastra/metrics.py`.

| Metric | Type | Labels |
| --- | --- | --- |
| `ishastra_http_requests_total` | counter | `method`, `endpoint`, `status` |
| `ishastra_http_request_duration_seconds` | histogram | `method`, `endpoint` |
| `ishastra_http_requests_in_progress` | gauge | `method`, `endpoint` |
| `ishastra_scope_gate_decisions_total` | counter | `decision`, `reason`, `tenant` |
| `ishastra_scope_gate_decision_duration_seconds` | histogram | `decision` |
| `ishastra_break_glass_activations_total` | counter | `tenant`, `result` |
| `ishastra_rate_limit_hits_total` | counter | `route_class`, `tier`, `allowed` |
| `ishastra_rate_limit_exceeded_total` | counter | `route_class`, `tier`, `identity_type` |
| `ishastra_jobs_total` | counter | `state`, `tenant` |
| `ishastra_jobs_active` | gauge | `tenant` |
| `ishastra_job_duration_seconds` | histogram | `profile`, `tenant` |
| `ishastra_job_queue_duration_seconds` | histogram | `profile` |
| `ishastra_job_state_transitions_total` | counter | `from`, `to` |
| `ishastra_queue_depth` | gauge | `mode` |
| `ishastra_workers_total` | gauge | `mode` |
| `ishastra_worker_busy` | gauge | `mode` |
| `ishastra_adapter_duration_seconds` | histogram | `adapter`, `tenant` |
| `ishastra_adapter_errors_total` | counter | `adapter`, `error_type`, `tenant` |
| `ishastra_adapter_timeout_total` | counter | `adapter`, `tenant` |
| `ishastra_auth_success_total` | counter | `tenant`, `tier` |
| `ishastra_auth_failures_total` | counter | `tenant`, `reason` |
| `ishastra_webhook_deliveries_total` | counter | `tenant`, `status` |
| `ishastra_webhook_failures_total` | counter | `tenant`, `error_type` |
| `ishastra_findings_total` | counter | `tenant`, `severity`, `adapter` |
| `ishastra_audit_events_total` | counter | `tenant`, `event_type` |
| `ishastra_audit_chain_length` | gauge | — |
| `ishastra_audit_chain_verified` | gauge | — |
| `ishastra_reports_total` | counter | `kind` |
| `ishastra_db_pool_size` | gauge | `dialect` |
| `ishastra_db_pool_available` | gauge | `dialect` |
| `ishastra_db_pool_acquire_seconds` | histogram | `dialect` |
| `ishastra_db_size_bytes` | gauge | `dialect` |
| `ishastra_build_info` | gauge | `version` |

Scope gate decisions use `decision="allowed"` or `decision="blocked"`. The
`reason` label holds the denial code, or `allowed` for an allow.

The in-process queue emits `ishastra_queue_depth` and worker gauges with
`mode="inprocess"`. The Kubernetes jobs queue does not emit those gauges yet.
Compliance scoring metrics and the `ishastra_assessment_*` Kubernetes job gauges
are not exported.

## Useful alert queries

```promql
# Scope gate denials by reason
sum by (reason) (rate(ishastra_scope_gate_decisions_total{decision="blocked"}[5m]))

# 5xx rate
sum(rate(ishastra_http_requests_total{status=~"5.."}[5m]))
  / sum(rate(ishastra_http_requests_total[5m]))

# Queue depth
ishastra_queue_depth

# Audit chain health (1 = verified)
ishastra_audit_chain_verified

# Break-glass activations
increase(ishastra_break_glass_activations_total[1h])
```

## Health endpoints

- `GET /api/health`: liveness. The process is running.
- `GET /api/ready`: readiness. Checks the database and audit chain, and the
  configured scope.

The Helm chart probes these paths. Use `/api/ready` behind a load balancer.

## OpenTelemetry

Set `OTEL_EXPORTER_OTLP_ENDPOINT` and install `.[otel]` to export traces. The
application also accepts `ISHASTRA_OTEL_ENABLED`; see the Compose file and Helm
values for how it is wired.

## Runbooks

- [API down](../runbooks/api-down.md)
- [Queue backlog](../runbooks/queue-backlog.md)
- [Scope gate denials](../runbooks/scope-gate-denials.md)
- [Database connections](../runbooks/db-connections.md)
- [Worker OOM](../runbooks/worker-oom.md)
- [Certificate expiry](../runbooks/certificate-expiry.md)
- [Redis issues](../runbooks/redis-issues.md)
- [Security incident](../runbooks/security-incident.md)

## Related

- [Docker Compose deployment](docker-compose.md)
- [Kubernetes deployment](kubernetes.md)
- [Helm deployment](helm.md)
- [Free tier deployment](free-tier.md)
