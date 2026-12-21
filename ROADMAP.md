# Roadmap

IshAstra is an authorization-first security assessment platform. Every
assessment target connection from a built-in adapter is checked against a
signed scope, and gate decisions, tool executions and limit events are recorded
in job evidence and the audit chain.

**Current status:** beta `4.0.2` (released 2026-12-18) for a supervised pilot.
Not certified or independently audited. See [CLAIMS.md](CLAIMS.md) for verified
and unverified claims.

Only items marked **Done** are built and verified. Everything else is
**Planned** until its evidence is published.

## Milestones

| Milestone | Target | Status | Exit criterion |
| --- | --- | --- | --- |
| 4.0.2 supervised pilot | 2026-12-18 | **Done** | Release, SBOM, signed images, Compose baseline, adversarial scope tests |
| Hardened gate evidence | 2026-12-19 | **Done** | Plugin opt-in, request caps, tool execution evidence, tamper tests, standalone gate API, threat model, offline verification walkthrough |
| Gate hardening follow-up | 2026-12-20 | **Done** | Pinned ownership HTTP checks, per-target limits enforced across probe adapters, key-management doc, top-level threat model, standalone API doc |
| PyPI distribution | 2027-01-31 | **Planned** | Trusted publishing enabled; a clean machine installs the package and runs `ishastra --version` and `ishastra scope-wizard` |
| OpenSSF Best Practices badge | 2027-01-31 | **Planned** | Project registered at bestpractices.dev and badge linked from README |
| Branch protection and required review | 2027-01-31 | **Planned** | `main` protected; one review and required checks enforced |
| PostgreSQL HA with Patroni | 2027-02-28 | **Done (experimental local profile)** | Patroni/etcd/HAProxy profile, failover runbook and automated leader-kill no-loss/no-duplicate test pass on one Docker host. Cross-host deployment, soak and measured RTO/RPO remain planned |
| 24-hour soak with restart | 2027-02-28 | **Planned** | Mid-flight kill loses no queued job; result published |
| Redis, SAML and PDF CI coverage | 2027-02-28 | **Planned** | CI covers `redis-streams`, SAML login and PDF export |
| Parser fuzzing | 2027-03-31 | **Planned** | Hypothesis targets for scope parsing and URL handling run in CI |
| Independent security review | 2027-06-30 | **Planned** | Third-party audit or penetration test of the scope gate and egress path |

## Completed in 4.0.x

- Release `v4.0.2` published with wheel, sdist, SBOM, checksums, Sigstore
  bundle and build provenance.
- Multi-arch container image `ghcr.io/hacker-194/ishastra-platform:4.0.2`
  published for `amd64` and `arm64`.
- GitHub Pages documentation deploy from `main`.
- Compose stack E2E scan and Kubernetes `kind` integration jobs in CI.
- Security alert backlog closed with documented dispositions in
  [docs/security/alert-triage.md](docs/security/alert-triage.md).
- Threat model published with explicit scope-signing limits in
  [docs/security/threat-model.md](docs/security/threat-model.md).
- Hosted target ownership challenges and API enforcement added for
  non-local assessment and probe targets.
- External tools fail closed without the egress gateway; redirects are not
  followed; gate denials are recorded in job evidence and the audit chain.
- Plugins are disabled by default for both entry-point and out-of-process
  loaders; per-job request caps and destructive-action checks are enforced.
- Signed bundles record tool arguments, timestamps and exit status, and reject
  edited, added, removed, reordered members and a swapped signature.
- Ownership HTTP challenges are pinned to a validated public IP; per-target
  rate and request limits are enforced across built-in probe adapters,
  including crawler and Git-exposure requests.
- Key-management, standalone Scope Gate and top-level threat-model docs were
  added, and the outbound connection audit is recorded in `docs/security-review.md`.

## Future direction

The current release line stays focused on authorization correctness, evidence
portability, deployment hardening and test coverage in the dated milestones
above. No LLM, MCP or AI-agent features are implemented or planned for this
release line; if such work is ever explored, authorization decisions must stay
outside those components.

## Not planned

New scanner engines, additional language adapters, a policy DSL, a marketplace,
mobile clients, a billing system, or a hosted multi-tenant service. Import
results from existing tools instead; see [docs/ecosystem.md](docs/ecosystem.md).

## How to help

Pick a planned item with a clear exit criterion and bring evidence, not
opinions. Issues with a reproducible run against an authorized target are the
most useful.
