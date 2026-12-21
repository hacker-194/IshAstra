# IshAstra Documentation

**Authorization-first security assessment.** IshAstra asks *"am I allowed to touch this?"* before it scans, then leaves a verifiable receipt of every decision.

## Quick start

```bash
git clone https://github.com/hacker-194/IshAstra.git
cd IshAstra
python3 -m venv .venv && . .venv/bin/activate
pip install -c constraints.txt -e .
ishastra scope-wizard --output scope.json --sign
export ISHASTRA_SCOPE_JWKS=config/scope-jwks.json
ishastra assess run \
  --target https://app.example.com/ \
  --scope scope.json \
  --profile web \
  --output result.sarif
```

The scope document is the authorization record: it lists the hosts, networks, ports and expiry the assessment may touch. Replace the example host and networks with targets you are authorized to test. The gate denies everything else before a connection is opened.

To try the platform without external targets, run `./scripts/demo.sh`. It starts a vulnerable loopback lab target, a signed narrow scope, and the API with its web UI, then prints the URL and API key.

## What IshAstra provides

- **Scope Gate** — three default-deny layers: URL/host/port, every resolved IP against `authorized_networks`, then a pinned destination to prevent DNS rebinding.
- **Adapters** — HTTP probe, crawler, dynamic validation, and wrapped Nuclei, nmap, SQLMap and Nikto. Built-in adapters re-check the gate; enabled plugins are outside enforcement.
- **IshAstra Proof** — Ed25519-signed grants and a hash-chained receipt for each allow/deny decision observed by the proof gate.
- **Evidence bundles** — `ishastra bundle` packages the job, findings, report, audit entries and exact scope into one signed, SHA-256-pinned zip. Verification works offline with the IshAstra CLI or the standalone standard-library script (no install).
- **Multi-tenancy** — API-key tenant isolation, per-tenant keys, and optional PostgreSQL row-level security.

## Architecture

```mermaid
flowchart LR
    API["REST API"] --> Q["Queue<br/>in-process · SQLite · PostgreSQL · Redis · k8s-jobs"]
    Q --> W["Assessment worker"]
    W --> G["Scope Gate<br/>3 default-deny layers"]
    G --> A["Adapters<br/>HTTP · crawler · nmap · Nuclei · SQLMap · Nikto"]
    A --> F["Findings + SARIF"]
    G -.-> P["IshAstra Proof<br/>audit chain"]
```

- **Database:** SQLite is available for local use and supervised single-process pilots. The supported production baseline is the [single-host PostgreSQL deployment runbook](https://github.com/hacker-194/IshAstra/blob/main/docs/quickstart/production.md). An experimental Patroni + etcd + HAProxy profile passed a local Docker failover test; see the [failover runbook](runbooks/failover.md).
- **Queue:** in-process is the default (a restart loses queued jobs). `sqlite`, `postgres`, `redis-streams`, and `k8s-jobs` are durable opt-in modes; `k8s-jobs` is experimental.
- **TLA+ model check:** 6 invariants across 21,458,641 states generated in a bounded address-policy model, plus a safety model of worker leases, capability tokens and the egress gateway across 3,803,303 states. Neither covers liveness, real clocks, etcd/Patroni consensus, PostgreSQL SQL, network partitions, redirects or adapters; not production verification.

## Deployment

| Target | Start here |
| :----- | :--------- |
| Local evaluation | [Local Dev](quickstart/local-dev.md) |
| Full local stack | Root `docker-compose.yml`; set all required values in `.env` |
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
| Deployment | Kubernetes, Helm, Compose, monitoring, runbooks |
| API Reference | Authentication, assessments, findings, scope, webhooks |
| Security | Threat model, supply chain, alert triage, worker security |
| Compliance | NIST 800-53, ISO 27001, SOC 2, PCI DSS mappings |
| Use Cases | Authorized scope, evidence signing, multi-tenant, compliance, monitoring |

## Project status

IshAstra is beta `4.0.2` and suitable for supervised use with explicit operational limits. The authorization core is model-checked, and tests and security scans run in CI. These checks are not a production security certification. Review [Production deployment](quickstart/production.md), [known limitations](operations/limitations.md), and the [threat model](security/threat-model.md) before relying on it for critical work.

## Community and license

- Questions and ideas: [GitHub Discussions](https://github.com/hacker-194/IshAstra/discussions)
- Bugs and feature requests: [GitHub Issues](https://github.com/hacker-194/IshAstra/issues)
- License: [Apache-2.0](https://github.com/hacker-194/IshAstra/blob/main/LICENSE)
- Legal: [Terms of Service](legal/terms.md) and [Privacy Policy](legal/privacy.md)
