# Limitations

Known edges of the current release (`4.0.2`). Each is a deliberate trade
off, not an undiscovered bug.

## Scope and authorization

- A scan is refused when the scope cannot be parsed or verified. That is the
  intended failure mode; it means a malformed `testing_hours` value or an
  unreadable JWKS stops work until fixed.
- Only UTC windows are accepted for `testing_hours`. Convert local schedules.
- IPv6 pinning and DNS-rebinding checks depend on the resolver the worker uses;
  a host that changes answers mid-scan is denied rather than re-evaluated.
- Ownership verification has no automatic expiry or DNS re-check. A host stays
  verified for its tenant until a new challenge replaces the record. DNS
  challenges use Cloudflare DNS-over-HTTPS; HTTP challenges connect directly to
  the host from the API process. Plain IP address targets cannot be verified
  and are refused while ownership enforcement is active.

## Coverage

- Detection quality is bounded by the adapters (probe, nuclei, nmap, nikto,
  sqlmap). IshAstra correlates and normalizes; it does not invent findings.
- Authenticated scans need a working auth config; multi-step MFA flows are not
  automated through the CLI (`multi_step` requires an auth config file).
- Nuclei and Nmap scripts are restricted to the template allowlist. A template
  you add yourself is out of coverage until it is listed.

## Operations

- SQLite is suitable for local use and supervised single-process pilots. The
  documented production baseline is single-host PostgreSQL. An experimental
  Patroni + etcd + HAProxy profile passed a local Docker leader-kill test; it
  is not a cross-host, soak-tested or measured-RTO/RPO HA guarantee.
- The PostgreSQL queue worker now issues short-lived, job-bound egress
  gateway capability tokens. The supported Compose deployment blocks direct
  outbound access from the API/queue process and lets target egress reach only
  the gateway. Assessments still share the Compose API/queue process: Compose
  is not a per-assessment container isolation boundary. Use the Kubernetes
  Jobs queue with gVisor/runtime isolation and a verified NetworkPolicy for
  job-level isolation.
- PDF reports require the system libraries WeasyPrint needs; without them the
  CLI falls back to printable HTML.
- Imported SARIF/Nuclei/ZAP findings carry the importing tool's confidence; the
  fields the source format does not provide stay at their defaults.

