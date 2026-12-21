# Use case: assessment evidence for control mapping

## Goal

Use authorized assessment results as one input to an organization's control
review. IshAstra output is not an audit opinion or proof that a control is
effective.

## Supported report workflow

The CLI can generate assessment-based evidence packs labelled NRB, NTA and NCSP.
The control mappings are internal labels; they are not verified against primary
regulatory texts and do not establish compliance:

```bash
ishastra evidence \
  --target https://authorized.example.com \
  --scope scope.json \
  --framework nrb \
  --format json \
  --output assessment-evidence.json
```

Run `ishastra evidence --help` for supported frameworks and output formats.
The command does not produce SOC 2, ISO 27001, PCI DSS, or NIST SP 800-53
certification evidence.

## Mapping and review

1. Select the framework and control scope with your compliance owner or
   qualified assessor.
2. Read the relevant [informational crosswalk](../compliance/nist.md).
   It identifies possible product relevance; it does not mark controls
   implemented or satisfied.
3. Review findings, coverage, scope, configuration, and provenance. Retain the
   signed bundle and supporting operational records according to your
   organization's policy.
4. Record limitations and operator-owned controls separately. Do not convert
   scanner results into a pass without a defined control test and reviewer.

IshAstra has no SOC 2, ISO 27001, or PCI DSS certification, and the supported
production baseline does not provide multi-host HA or automatic failover.
