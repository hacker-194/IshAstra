# Security Policy

**Version:** 4.0.2 · **Last updated:** 2026-12-18

IshAstra runs security tools, so the platform itself is held to the same standard:
default-deny authorization, tamper-evident audit, and no silent failure paths.
This page states what is supported, how to report a problem, and what we do and
do not claim.

## Supported versions

| Version | Supported | Notes |
|---------|-----------|-------|
| 4.0.2 | Yes | Active fixes |
| 4.0.1 | Yes | Security fixes only |
| 4.0.0 | Yes | Security fixes only |
| 3.5.x | No | Upgrade to 4.0.2 |
| < 3.5 | No | — |

Only the latest release on `main` receives security fixes.

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Use GitHub's private advisory flow:

1. Open <https://github.com/hacker-194/IshAstra/security/advisories/new>.
2. Describe the impact, affected version/commit, and a minimal reproduction.
3. If the report involves a live target, use only targets you are authorized to
   test.

There is **no paid bug bounty program** at this time. Reports are handled on a
best-effort basis by the maintainers; this is a community project, not a vendor
with a contractual SLA.

### What to expect

| Step | Target |
|------|--------|
| Acknowledgment | 5 business days |
| Triage and severity assessment | 10 business days |
| Fix or documented mitigation | 90 days for high/critical, or a public advisory if longer |
| Credit | Named in the advisory unless you ask otherwise |

If a report is not handled within those windows, you may disclose publicly after
coordinating with the maintainers.

## Scope

In scope:

- `src/ishastra/` (API, scope gate, adapters, audit chain, crypto, redaction)
- Shipped container image and Helm chart defaults
- Scope-document handling, signing, and break-glass flow
- Authentication and tenant isolation in the API

Out of scope:

- Operator infrastructure (cluster, cloud IAM, TLS termination, DNS)
- Findings produced by scanners against third-party targets
- Denial of service that requires unbounded resources
- Missing hardening headers on endpoints that are unauthenticated by design
  (`/api/health`, `/api/ready`)

## Security model (summary)

| Control | Implementation |
|---------|----------------|
| Default deny | Every assessment target connection from built-in adapters passes `scope.check()`/`scope.destination()`; platform outbound paths and enabled plugins are not all routed through the gate |
| DNS rebinding | Validation returns a pinned `Destination` (scheme, host, port, IP); adapters connect to that IP |
| Tenant identity | Derived from a validated API key (SHA-256 at rest), never from a request header |
| Audit integrity | Append-only HMAC-sealed chain (`ISHASTRA_AUDIT_HMAC_KEY`), verified after restore |
| Secrets at rest | AES-GCM envelope encryption (`ISHASTRA_ENCRYPTION_KEY`) |
| Output hygiene | Redaction at every boundary (findings, SARIF, reports, logs, webhooks) |
| Container | Non-root `ishastra` user, read-only-friendly runtime, healthcheck |

Details: [`docs/scope-gate/concepts.md`](docs/scope-gate/concepts.md),
[`ARCHITECTURE.md`](ARCHITECTURE.md),
[`docs/quickstart/production.md`](docs/quickstart/production.md).

## Limitations

These are stated so nobody builds against guarantees that do not exist. The full list lives in CLAIMS.md.

- **Single-host production baseline.** PostgreSQL is used by the documented
  single-host Compose deployment. An experimental Patroni + etcd + HAProxy
  profile passed a single-host Docker leader-kill test; it is not a production
  HA guarantee, has no measured RTO/RPO and has no cross-host or soak evidence.
  SQLite remains for local use and supervised single-process pilots (see
  `CLAIMS.md`).
- **No third-party security audit or certification.** TLA+ model checking of the scope-gate address policy (6 invariants, 21,458,641 states generated), the worker lease/capability/egress safety model (3,803,303 states generated), and adversarial unit tests are evidence, not a penetration test or production proof. The models exclude liveness, real clocks, etcd/Patroni consensus, PostgreSQL SQL, network partitions, redirects and adapters. No SOC 2, ISO 27001, or PCI DSS certificate exists.
- **Compliance docs are control mappings, not certifications.** `docs/compliance/*` maps controls to IshAstra features; no auditor has issued a certificate.
- **Remote assessments depend on the egress gateway in the Compose baseline.**
  Compose blocks direct target egress from the API, and queue workers issue
  short-lived, job-bound capability tokens so the gateway admits target
  traffic. Other deployment types need independently verified egress controls.
  Tools are not sandboxed per job.
- **Limited performance evidence.** A one-hour paced single-host CI soak is recorded in [`docs/reliability.md`](docs/reliability.md). A 100-VU Locust soak runs in CI on `main` and tags; its harness was fixed on 2026-12-18. Multi-node performance tests do not exist, so there is no general capacity commitment.
- **k8s-jobs queue is experimental.** Integration tests exist but are skipped without a cluster. Not the default queue mode.
- **Redis Streams is not an HA guarantee.** Functional queue tests exist, but no multi-host failover or production throughput guarantee is established. See [`docs/reliability.md`](docs/reliability.md).
- **Not on PyPI yet.** Install from the repository or build the wheel.
- **No storage quotas or artifact lifecycle enforcement.** The platform does not enforce per-tenant disk quotas or artifact retention states; disk-full writes surface as ordinary I/O errors. Enforced limits are the evidence bundle ceiling, API request-body limits, the worker queue bound, and the worker RSS check.

## Hardening checklist for operators

- [ ] `ISHASTRA_ENV=production` (refuses placeholder keys, disables `/docs`)
- [ ] TLS terminated by a reverse proxy; `ISHASTRA_TRUSTED_PROXIES` set
- [ ] `ISHASTRA_API_KEY`, `ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_ENCRYPTION_KEY` from a
      secret manager, rotated after bootstrap
- [ ] Signed scope document loaded; unsigned/expired documents rejected
- [ ] Verify Compose network segmentation and retain host-level egress filtering
- [ ] Backups off-host and **one restore rehearsed**
- [ ] `/api/ready` probed by the load balancer; alert routed to a human
- [ ] Image pinned by digest

See [`docs/quickstart/production.md`](docs/quickstart/production.md) for the
full go-live checklist.
