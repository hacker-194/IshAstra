# Use case: authorized scope assessment

## Goal

Run an assessment only against systems for which you have explicit
authorization, with a scope document that limits the permitted targets.

## Preconditions

- Obtain written permission for the targets and testing window.
- Create a narrow scope document (see `scope.example.json` and
  `docs/scope-gate/configuration.md`). Keep `ISHASTRA_SCOPE_FILE` pointed at it.
- Review
  [acceptable use](https://github.com/hacker-194/IshAstra/blob/main/ACCEPTABLE_USE.md)
  and the [production limitations](../quickstart/production.md).

## Workflow

1. Confirm the active scope with `GET /api/scope`, or set it at runtime with
   `POST /api/scope`.
2. Test a target against the gate with `POST /api/scope/check`.
3. Submit the assessment with `POST /api/assess`:

   ```bash
   curl -fsS -X POST http://127.0.0.1:3000/api/assess \
     -H "Authorization: Bearer $ISHASTRA_API_KEY" \
     -H "Content-Type: application/json" \
     -d @examples/profiles/quick-evidence.json
   ```

4. Read the job with `GET /api/assess/{jobId}`, export SARIF 2.1.0 from
   `GET /api/assess/{jobId}/sarif`, and read the CI gate result from
   `GET /api/assess/{jobId}/ci-summary`.

Out-of-scope targets return HTTP `403` and are recorded in the audit chain as
`scope_gate_denied`. An empty finding list does not prove a target is secure;
review coverage and any `partial: true` warnings.

## Deployment boundary

The supported deployment is a single-host Node.js 22 process. External scanner
binaries (`nmap`, `nuclei`, `nikto`, `sqlmap`) are optional and are not bundled
in the container; missing tools are reported as unavailable rather than clean.
See the [Assessments API](../api/assessments.md) for request fields.
