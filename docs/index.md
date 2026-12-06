# IshAstra Documentation

**Authorization-first security assessment.** IshAstra asks *"am I allowed to touch this?"* before it scans, then leaves a verifiable receipt of every decision.

## Quick start

```bash
git clone https://github.com/hacker-194/IshAstra.git
cd IshAstra
python3 -m venv .venv && . .venv/bin/activate
pip install -c constraints.txt -e .
ishastra demo
```

`ishastra demo` starts a self-contained instance at `http://127.0.0.1:8000` with a generated admin key, an Ed25519-signed localhost-only scope, and a SQLite database. It prints the API key to paste into the UI; nothing outside `./.ishastra-demo/` is modified.

## Run your first assessment

```bash
ishastra scope-wizard --output scope.json
ishastra assess run \
  --target https://app.example.com/ \
  --scope scope.json \
  --profile web \
  --output result.sarif
```

The scope document is the authorization record: it lists the hosts, networks, ports and expiry the assessment may touch. The gate denies everything else before a connection is opened.

## What IshAstra provides

- **Scope Gate** — three default-deny layers: URL/host/port, every resolved IP against `authorized_networks`, then a pinned destination to prevent DNS rebinding.
- **Adapters** — HTTP probe, crawler, dynamic validation, and wrapped Nuclei, nmap, SQLMap and Nikto. Every adapter re-checks the gate.
- **IshAstra Proof** — Ed25519-signed grants and a hash-chained receipt for every allow/deny decision.
- **Evidence bundles** — `ishastra bundle` packages the job, findings, report, audit entries and exact scope into one signed, SHA-256-pinned zip that verifies offline.
- **Multi-tenancy** — API-key tenant isolation, per-tenant keys, and optional PostgreSQL row-level security.

## Architecture

```mermaid
flowchart LR
    API["REST API"] --> Q["Queue<br/>in-process · Redis Streams"]
    Q --> W["Assessment worker"]
    W --> G["Scope Gate<br/>3 default-deny layers"]
    G --> A["Adapters<br/>HTTP · crawler · nmap · Nuclei · SQLMap · Nikto"]
    A --> F["Findings + SARIF"]
    G -.-> P["IshAstra Proof<br/>audit chain"]
```

- **Database:** SQLite is available for local use and supervised single-process pilots. The supported production baseline is the [single-host PostgreSQL deployment runbook](https://github.com/hacker-194/IshAstra/blob/main/deploy/single-host/README.md); it does not provide HA or automatic failover.
- **Queue:** in-process is the default (a restart loses queued jobs). Redis Streams is the durable option for multiple workers.
- **Formal verification:** 6 TLA+ invariants across 21,458,641 states.

## Deployment

| Target | Start here |
| :----- | :--------- |
| Local evaluation | `ishastra demo` |
| Full local stack | Root `docker-compose.yml`; set all required values from `.env.example` |
| Single-host production | [Production deployment](quickstart/production.md) |
| Kubernetes / Helm (not production-supported) | [Helm guide](deployment/helm.md) |
| Free tier | [Free-tier deployment](deployment/free-tier.md) |

## Documentation map

| Section | Contents |
| :------ | :------- |
| Quick Start | Install, scope, assess, serve |
| Architecture | Components, Scope Gate, adapters, jobs, proof chain, decisions |
| Operations | Limitations, backup and recovery, reliability, multi-node HA |
| Scope Gate | Concepts, configuration, policies, break-glass, TLA+ |
| Deployment | Kubernetes, Helm, Terraform, Compose, monitoring, runbooks |
| API Reference | Authentication, assessments, findings, scope, webhooks |
| Security | Threat model, supply chain, alert triage, worker security |
| Compliance | NIST 800-53, ISO 27001, SOC 2, PCI DSS mappings |
| Use Cases | Authorized scope, evidence signing, multi-tenant, compliance, monitoring |

## Project status

IshAstra is suitable for supervised use with explicit operational limits. The authorization core is model-checked and tests/security scans run in CI, but those checks are not a production security certification. Review [Production deployment](quickstart/production.md), [known limitations](operations/limitations.md), and the [threat model](https://github.com/hacker-194/IshAstra/blob/main/SECURITY.md) before relying on it for critical work.

## Community and license

- Questions and ideas: [GitHub Discussions](https://github.com/hacker-194/IshAstra/discussions)
- Bugs and feature requests: [GitHub Issues](https://github.com/hacker-194/IshAstra/issues)
- License: [Apache-2.0](license.md)
