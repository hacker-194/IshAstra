# Runbook: Worker out of memory

The documented production topology is a single host. Kubernetes and Helm
deployment artifacts are experimental and do not establish a supported
multi-worker or autoscaling topology.

## Diagnose

1. Record affected job IDs and inspect their current states with
   `GET /api/assess/{job_id}` before retrying work.
2. Preserve worker and container-runtime logs, termination reason, host memory
   pressure, and the configured memory limit.
3. Check whether failures correlate with a particular assessment profile,
   target count, or adapter. Review the assessment and worker logs before
   attributing the failure to a memory leak.

## Mitigate

- Restore available host memory and restart only the affected process or
  container after preserving diagnostics.
- Reduce assessment scope or concurrency while monitoring memory and job
  completion. `ISHASTRA_WORKERS` configures adapter worker concurrency; change
  it gradually and re-test the workload.
- Do not add worker replicas as an immediate mitigation. The supported
  deployment does not promise multi-host scaling, and additional processes
  require a deliberately designed queue and database topology.
- Avoid claiming or configuring per-assessment memory limits unless the
  deployment actually enforces them.

For deployment constraints, see [Docker Compose deployment](../deployment/docker-compose.md)
and [Job orchestration architecture](../architecture/jobs.md). For stuck work,
see [Assessment queue backlog](queue-backlog.md).
