# Use case: authorized scope assessment

## Goal

Run an assessment only against systems for which you have explicit
authorization, with a scope document that limits the permitted targets.

## Preconditions

- Obtain written permission for the targets and testing window.
- Create a narrow scope document and sign it with an operator-controlled
  Ed25519 key. Keep the private key off the assessment host where practical.
- Review
  [acceptable use](https://github.com/hacker-194/IshAstra/blob/main/ACCEPTABLE_USE.md) and the
  [production limitations](../quickstart/production.md).

## CLI workflow

```bash
ishastra scope-wizard --output scope.json
ishastra scope-sign --scope scope.json --key scope-private.pem --kid scope-key-1

ishastra assess run \
  --target https://authorized.example.com \
  --scope scope.json \
  --profile web \
  --output findings.sarif \
  --proof-out proof.json

ishastra verify proof.json
```

The assessment command writes findings as SARIF and can optionally write an
IshAstra Proof pack. It does not create a compliance certification. Always
review the run's coverage and warnings before treating an empty result as
evidence that a target is secure.

## Deployment boundary

Production queue workers do not currently issue or attach gateway capability
tokens, and external assessment tools are not isolated in per-assessment
containers. Do not treat the presence of a gateway URL as proof that production
scan traffic is gateway-enforced. Use host/network egress controls and only
trusted assessment workloads.

For API-based submission, see the [Assessments API](../api/assessments.md).
