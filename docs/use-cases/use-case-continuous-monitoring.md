# Use case: recurring authorized assessments

## Goal

Schedule repeat assessments of an authorized target and compare the resulting
jobs and findings over time.

## Preconditions

- The target owner has authorized recurring tests and defined the allowed
  targets, methods, and schedule.
- A valid scope and API key are configured.
- The operator has reviewed the deployment's
  [production limitations](../quickstart/production.md).

## Schedule assessments

Submit jobs from an organization-managed scheduler (cron, CI, or workflow
runner) with a Bearer API key:

```bash
curl -fsS -X POST http://127.0.0.1:3000/api/assess \
  -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  -H "Content-Type: application/json" \
  -d @examples/profiles/quick-evidence.json
```

Read job state from `GET /api/assess/{jobId}`, SARIF from
`GET /api/assess/{jobId}/sarif`, and trend summaries from
`GET /api/findings/trends`. Configure scheduling, credential rotation, retry
policy, and result retention in your own environment.

## Operational limits

Repeated assessments do not by themselves provide continuous monitoring,
alerting, or an availability guarantee. Review each assessment's coverage and
`partial` results. See the [Assessments API](../api/assessments.md) and
[known limitations](../operations/limitations.md).
