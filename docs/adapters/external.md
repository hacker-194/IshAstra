# External Tool Adapters

IshAstra can run four optional external tools for deeper checks. These
adapters require the tool binary on `PATH`:

| ID | Tool | Asset types | Purpose |
| --- | --- | --- | --- |
| `nmap` | nmap | web, host | TCP connect discovery on explicitly authorized service ports |
| `nuclei` | nuclei | web | Fixed, non-destructive template checks with JSONL output |
| `nikto` | nikto | web | Bounded web server scan with conservative settings |
| `sqlmap` | sqlmap | web, api | Read-only SQL injection detection with explicit high-risk authorization |

## Availability

The adapter registry checks whether each binary is on `PATH`. The default
`node:22-alpine` container image does not bundle these tools, so they are
reported as `unavailable` and assessments are marked `partial: true`. IshAstra
never reports skipped external tools as clean scans. See
[Built-in Adapters](./built-in.md) and
[Template Allowlist](./template-allowlist.md).

## Isolation and limits

- External tools are not isolated in per-assessment containers in the
  supported single-host deployment.
- Run only against targets explicitly authorized in the active scope, with a
  network boundary you control.
- Scope authorization is enforced before any adapter runs; out-of-scope
  targets are refused with HTTP `403`.

## References

- [Enforcement Matrix](../scope-gate/enforcement-matrix.md)
- [Egress Enforcement](../architecture/EGRESS_ENFORCEMENT.md)
- [Adapter Architecture](../architecture/adapters.md)
