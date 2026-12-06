# Limitations

Known edges of the current release (`4.0.0`). Each is a deliberate trade
off, not an undiscovered bug.

## Scope and authorization

- A scan is refused when the scope cannot be parsed or verified. That is the
  intended failure mode; it means a malformed `testing_hours` value or an
  unreadable JWKS stops work until fixed.
- Only UTC windows are accepted for `testing_hours`. Convert local schedules.
- IPv6 pinning and DNS-rebinding checks depend on the resolver the worker uses;
  a host that changes answers mid-scan is denied rather than re-evaluated.

## Coverage

- Detection quality is bounded by the adapters (probe, nuclei, nmap, nikto,
  sqlmap). IshAstra correlates and normalizes; it does not invent findings.
- Authenticated scans need a working auth config; multi-step MFA flows are not
  automated through the CLI (`multi_step` requires an auth config file).
- Nuclei and Nmap scripts are restricted to the template allowlist. A template
  you add yourself is out of coverage until it is listed.

## Operations

- SQLite is the default backend and allows one writer. Use PostgreSQL for more
  than a single worker (experimental, single-host only).
- PDF reports require the system libraries WeasyPrint needs; without them the
  CLI falls back to printable HTML.
- Imported SARIF/Nuclei/ZAP findings carry the importing tool's confidence; the
  fields the source format does not provide stay at their defaults.

## Architecture

- No multi-node guarantee — multi-node scheduling, exactly-once execution and automated failover are not supported
- PostgreSQL is experimental — loop-aware pools and a single-host worker path are tested; no HA or multi-node support
- `k8s-jobs` queue mode is experimental — integration tests exist but are skipped without a cluster
- `redis-streams` queue mode has no integration tests in CI — code exists but is untested in the test suite
- External tools require the egress gateway — nmap, nuclei, nikto, and sqlmap refuse to run without it; they still execute on the worker host after the check (no sandbox isolation)
- Not on PyPI yet — install from the repository or build the wheel
- Resource management components are implemented but not characterized — streaming, bounded queues, artifact lifecycle, storage quotas, evidence compression, DB optimization, and resource profiles are coded and unit-tested (46 tests) but carry no benchmark numbers, no soak data, and no documented production tuning guidance beyond RESOURCE_MANAGEMENT.md