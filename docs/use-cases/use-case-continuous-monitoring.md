# Use case: recurring authorized assessments

## Goal

Schedule repeat assessments of an authorized target and compare the resulting
jobs and findings over time.

## Preconditions

- The target owner has authorized recurring tests and defined the allowed
  targets, methods, and schedule.
- A valid scope and API key are configured.
- The operator has reviewed the deployment's
  [egress and isolation limitations](../quickstart/production.md).

## Schedule assessments

Use the CLI from a trusted runner, or submit jobs to the API from an
organization-managed scheduler. For example, a scheduled runner can invoke:

```bash
ishastra assess run \
  --target https://authorized.example.com \
  --scope scope.json \
  --profile web \
  --output findings.sarif
```

For API submission, send a Bearer API key to `POST /api/assess` with the
authorized `target` and desired `profile`; see the
[Assessments API](../api/assessments.md). Configure the scheduler, credential
rotation, retry policy, and result retention in your own environment.

Do not assume the command or API automatically creates a signed evidence ZIP;
create one separately when required with the
[bundle workflow](use-case-evidence-signing.md).

## Operational limits

Repeated assessments do not by themselves provide continuous monitoring,
alerting, or an availability guarantee. The Compose deployment blocks direct
target egress, and PostgreSQL workers issue job-bound gateway capability
tokens. Workloads still lack per-assessment containers. Other deployment types
need independently verified egress
controls. Review each assessment's coverage and partial results.
