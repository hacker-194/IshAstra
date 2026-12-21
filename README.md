<div align="center">

<img src="./assets/banner.svg" alt="IshAstra — Authorization-First Security Assessment Platform" width="100%">

<br>

### Authorization is enforced before every assessment target connection from built-in adapters.

**Beta release 4.0.2.** Ready for a supervised pilot.
⚠ **No third-party security audit.** Single-host PostgreSQL is the default baseline; Patroni HA is an experimental profile. ⚠

<br>

[![License](https://img.shields.io/github/license/hacker-194/IshAstra?style=for-the-badge&color=2563eb)](LICENSE)
[![Node.js](https://img.shields.io/badge/node.js-20%2B-339933?style=for-the-badge&logo=node.js&logoColor=white)](https://nodejs.org)
[![Express](https://img.shields.io/badge/express-5-000000?style=for-the-badge&logo=express&logoColor=white)](https://expressjs.com)
[![Status](https://img.shields.io/badge/status-4.0.2%20beta-f59e0b?style=flat-square)](CLAIMS.md)

<p>
  <a href="#quick-start"><b>Quick start</b></a> &nbsp;·&nbsp;
  <a href="#architecture"><b>Architecture</b></a> &nbsp;·&nbsp;
  <a href="#documentation"><b>Docs</b></a> &nbsp;·&nbsp;
  <a href="#security"><b>Security</b></a> &nbsp;·&nbsp;
  <a href="#contributing"><b>Contributing</b></a>
</p>

</div>

## Status

IshAstra `4.0.2` (beta) is an authorization-first security assessment, audit-evidence, and supply-chain readiness platform running on **Node.js 20+ / Express 5** with a bilingual **English / नेपाली (`इशअस्त्र`)** interface. It is **not** independently audited or certified (no SOC 2, ISO 27001, or PCI DSS attestation yet). Review [CLAIMS.md](CLAIMS.md) for what IshAstra proves vs. does not prove.

### Core Capabilities

- **Default-Deny Scope Gate**: Every assessment is checked against written authorization (`scope.example.json` or runtime scope) before execution.
- **Compliance & Audit Evidence Packs**: Source-aligned mappings for **NTA Byelaw 2077 (clauses 31, 49, 53–56)**, **NRB CRG 2023 (§§141, 145–147, 155–156, 159)**, **NCSP 2023 (2080 BS)**, and 7 Asian frameworks (MAS TRM, BNM RMiT, OJK/SEOJK 29/2022, BSP M-2024-029, BOT SorKorChor 5/2566, India RBI/CERT-In/SEBI/DPDP, Vietnam Law 116/2025), with Bikram Sambat dates and offline tamper-evident verification.
- **Trust Passport & 6-Hour Emergency Roll-Call**: Shareable signed vendor readiness cards (0–100 due-care score), SSRF-protected safe HTTP header probes, emergency CVE roll-call coordination, and signed regulator dossier exports.
- **Safe-Harbor Digital Testing Permits**: Time-boxed, HMAC-signed authorization tokens with instant kill-switch revocation.
- **Security & Operations**: Built-in RFC 6238 TOTP MFA + recovery codes, hash-chained audit trail, PTaaS human validation queue, white-label partner portal, and commercial licensing (NPR / USD).

## Quick start

```bash
cp .env.example .env
npm install
npm run lint
npm start
```

Open `http://localhost:3000`. Configure strong random values for `ISHASTRA_API_KEY`, `ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_BUNDLE_SECRET`, `ISHASTRA_LICENSE_SECRET`, and `ISHASTRA_PASSPORT_SECRET` before any production deployment.

> **Important**: This standalone Node.js runtime stores state in memory and marks seeded vendor/roll-call entries as **Sample**. Connect a persistent database (e.g., PostgreSQL) and fixed signing secrets before production pilots.

### Docker

```bash
docker build -t ishastra:4.0.2 .
docker run -p 3000:3000 --env-file .env ishastra:4.0.2
```

### Use in CI

The bundled GitHub Action runs a scoped assessment and uploads SARIF:

```yaml
- uses: hacker-194/IshAstra@main  # pin to a commit SHA in production
  with:
    target: https://staging.example.com
    scope-file: scope.json          # signed; the gate refuses anything else
    profile: web-deep
    fail-on-findings: "true"
```

## Architecture

```mermaid
flowchart TB
    API["REST API<br/>FastAPI"] --> Q["Job queue<br/>in-process · Redis Streams · k8s-jobs"]
    Q --> W["Assessment worker<br/>threaded pool"]

    subgraph GATE["Scope Gate: default-deny authorization"]
        direction LR
        L1["Layer 1<br/>URL / Host"] --> L2["Layer 2<br/>DNS / IP policy"] --> L3["Layer 3<br/>Pinned destination"]
        L3 -.-> OBS["Observer<br/>IshAstra Proof"]
    end

    W --> GATE

    subgraph AD["Adapter framework"]
        direction LR
        HTTP["HTTP probe"]
        CRAWL["Crawler"]
        DYN["Dynamic validation"]
        EXT["External<br/>nmap · Nuclei · SQLMap · Nikto"]
    end

    GATE --> AD
    AD --> F["Findings engine<br/>Normalize → Dedupe → Redact → Persist (SQLite) → Export"]
```

> Built-in adapters re-check the Scope Gate internally. Plugins and hostile in-process code can open their own sockets; use network isolation when that matters.

## Security model

| Component | What it does | Key property |
| :-------- | :----------- | :----------- |
| **Capability tokens** | Ed25519-signed tokens (TTL ≤ 900 s) carrying tenant, engagement, targets, pinned IPs, allowed ports/protocols/tools, budget | Signed and verifiable offline; production queue workers issue short-lived, job-bound tokens, and the tools they pass them to are not sandboxed |
| **Egress gateway** | CONNECT proxy that validates supplied capability tokens | Default-deny with allow/deny receipts; Compose workers supply job-bound tokens, and other deployments must supply their own |
| **Evidence signing** | Canonical JSON + Ed25519 manifest; SHA-256 pinned members | Tamper-evident; offline verification; supports control-mapping evidence |

```mermaid
flowchart LR
    CAP["Capability<br/>Token (Ed25519)"] --> EG["Egress<br/>Gateway (component)"]
    EG -. "job-bound token" .-> TOOLS["Nuclei · nmap · HTTP"]
    TOOLS --> ES["Evidence<br/>Signing"]
    ES --> BUNDLE["Signed<br/>evidence.zip"]
```

## Core capabilities

### 1. Scope Gate: default-deny authorization

<sub><code>src/ishastra/core/scope.py</code></sub>

```mermaid
flowchart LR
    R(["Outbound<br/>request"]) --> L1{"Layer 1<br/>URL · host · port<br/>in scope?"}
    L1 -- "no" --> D1["DENY"]
    L1 -- "yes" --> L2{"Layer 2<br/>every resolved IP<br/>authorized?"}
    L2 -- "no" --> D2["DENY"]
    L2 -- "yes" --> L3["Layer 3<br/>pin destination<br/>scheme · host · port · IP"]
    L3 --> OK(["ALLOW<br/>connect to pinned IP only"])
    D1 -.-> PR["Receipt in audit chain"]
    D2 -.-> PR
    OK -.-> PR

    classDef deny fill:#3b0d0d,stroke:#f87171,color:#fecaca
    classDef allow fill:#052e1c,stroke:#34d399,color:#a7f3d0
    class D1,D2 deny
    class OK allow
```

| Layer | What it checks | Resolves DNS? |
| :---- | :------------- | :-----------: |
| **1 · URL / Host** | Structure, host against include/exclude, port against `allowed_ports` | No |
| **2 · DNS / IP** | Resolves the hostname and validates **every** IP against `authorized_networks`. Special-use addresses (loopback, link-local, private, multicast) are denied unless explicitly authorized | Yes |
| **3 · Pinned destination** | Returns a single `Destination` (scheme, host, port, IP), which prevents DNS rebinding | n/a |

- **`ContextVar` isolation:** per-task scope binding for multi-tenant safety
- **TLA+ model-checked spec:** 6 invariants verified in a bounded model of the address policy (21,458,641 states generated), plus a separate safety model for worker lease fencing, capability tokens and the egress gateway (3,803,303 states generated). The models exclude liveness, real clocks, etcd/Patroni consensus, PostgreSQL SQL, network partitions, redirects and adapters; they are not production verification

### 2. Break-glass dual approval

<sub><code>src/ishastra/core/scope_breakglass.py</code></sub>

Emergency authorization with a dual-approval workflow. Time-bounded, audited and metrics-instrumented.

### 3. IshAstra Proof: cryptographic audit chain

```mermaid
flowchart LR
    G["Grant<br/>authorized scope"] --> GT["Gate<br/>allow / deny"] --> P["Proof<br/>receipt in chain"] --> V["Verify<br/>offline"]
```

Job evidence records gate decisions and tool executions; the audit chain is HMAC-sealed. With IshAstra Proof, each decision the gate observes is signed into a hash-chained receipt. Verification supports evidence collection; it is not a certification.

### 4. Adapter framework: real tools, normalized output

- **Built-in:** HTTP Probe, Crawler, Dynamic Validation
- **External:** nmap, Nuclei, SQLMap, Nikto
- All adapters re-check the Scope Gate internally
- **Enforcement modes:** `proxy` (routed through the CONNECT gateway; external tools refuse to run without it), `none` (in-process scope gate and pinned destination; host firewall or network policy adds a hard boundary)

| Adapter | Enforcement | Notes |
| :------ | :---------- | :---- |
| HTTP Probe | `none` | In-process scope gate; connects to the pinned IP, no proxy |
| Nuclei | `proxy` | Gateway CONNECT proxy; refuses without a gateway |
| nmap | `proxy` | `--proxies <gateway>`; refuses without a gateway |
| SQLMap | `proxy` | `--proxy <gateway>`; refuses without a gateway |
| Nikto | `proxy` | `-useproxy <gateway>`; refuses without a gateway |

## How IshAstra compares with scanner-native guardrails

IshAstra is not a replacement for Burp Suite, OWASP ZAP, Nuclei, nmap, SQLMap
or Nikto. It coordinates built-in probes and wrapped external tools. The
comparison below is limited to scope guardrails and evidence; each scanner has
its own scope features, and those features should be checked in that tool's
documentation.

| Question | Guardrails built into a scanner (varies by tool) | IshAstra |
| :------- | :----------------------------------------------- | :------- |
| Where is authorization defined? | Target lists, scope settings or project configuration in that tool; scope features differ by tool. | One signed scope document with include/exclude, authorized networks, ports, expiry/revocation and optional Ed25519 JWKS verification. |
| What is checked before a request? | The tool applies its own scope to traffic it sends; a wrapper or plugin can bypass that tool's control. | Built-in HTTP/TCP adapters check host, port and every resolved IP against the scope, then pin the destination IP; assessment redirects are not followed. |
| What about external scanners? | Each scanner is configured separately; keeping its target list consistent is an operator task. | External nmap, Nuclei, SQLMap and Nikto fail closed without the egress gateway, which validates job-bound capability tokens. |
| What evidence is left? | Logs, project files or reports from each tool; usually unsigned and tool-specific. | Hash-chained audit entries plus Ed25519-signed evidence bundles that can be verified offline and reject edited, added, removed or reordered members. |
| Does it replace the scanner? | It is the scanner. | No: it adds authorization, limits, gateway enforcement and evidence around existing tools and built-in probes. |

### Why not just rely on guardrails built into other tools?

If one scanner is the only tool you use, its native scope or target controls
are often the simplest and most complete choice for that tool. Use them.
IshAstra does not replace mature scanner engines or their per-tool scope
features.

IshAstra is useful when one authorization record must cover multiple adapter
and tool types, queued or remote workers, several tenants or an external
auditor. It adds a default-deny signed scope, DNS-rebinding-aware pinning,
per-job and per-target limits, fail-closed gateway enforcement for external
tools, and an offline-verifiable evidence bundle. These are controls around
the assessment workflow, not a claim that native scanner guardrails do not
exist.

It is not a superset of those tools: some scanners have richer per-tool scope
controls, IshAstra does not OS-sandbox external tool processes, enabled
plugins can bypass the gate, and this beta release has no independent security
audit. A team using a single tool with its own scope settings may not need
IshAstra at all.

## Signed evidence bundles

`ishastra bundle` packages job evidence into one zip. The manifest is **Ed25519-signed** and every member is **SHA-256 pinned**. Verification needs no network and uses the IshAstra CLI; edited, added, removed or reordered members and a swapped signature are rejected.

```mermaid
flowchart LR
    A["Job result"] --> M
    B["Findings<br/>SARIF"] --> M
    C["HTML report"] --> M
    D["Audit-chain<br/>entries"] --> M
    E["Exact scope<br/>document"] --> M
    M["Signed manifest<br/>Ed25519 · SHA-256 pinned"] --> Z["evidence.zip"]
    Z --> VF["Offline verify<br/>tampering rejected"]
```

```bash
# Create
ishastra bundle --job <job-id> --scope scope.json --key scope-signing-key.pem --kid <kid> -o evidence.zip

# Verify (offline)
ishastra bundle --verify evidence.zip --jwks jwks.json
```

## Deployment

| Environment                | Command                                                        |   Cost   |
| :------------------------- | :------------------------------------------------------------- | :------: |
| **Free tier (Oracle)**     | `./scripts/bootstrap-free.sh`                                  | $0/month |
| **One command (Compose)**  | `./bootstrap.sh`                                               |   Free   |
| **Single-host production** | `deploy/single-host` (Compose + Caddy TLS), one writer          |   Low    |
| **Local dev**              | `docker compose up -d` (after setting the required passwords)  |   Free   |
| **Kubernetes (Helm; experimental)** | [Chart validation only](docs/deployment/helm.md) | Varies |

<details>
<summary><b>Free tier: $0/month on Oracle Cloud Always Free</b></summary>

<br>

```bash
# One-shot bootstrap on Oracle Cloud Always Free
git clone https://github.com/hacker-194/IshAstra.git
cd IshAstra
chmod +x scripts/bootstrap-free.sh
./scripts/bootstrap-free.sh
```

| Component | Details |
| :-------- | :------ |
| k0s cluster | Oracle Always Free Arm (2 OCPU / 12 GB total, halved by Oracle in June 2026). Add a third controller for quorum |
| Neon PostgreSQL | Serverless, 0.5 GB free |
| Upstash Redis | Serverless, 256 MB free |
| Cloudflare Tunnel | Ingress with zero public IP and DDoS protection |
| SealedSecrets | Git-safe secret management |
| Prometheus + Grafana | Monitoring out of the box |
| IshAstra ScopeGate API | Served at `https://api.yourdomain.com` |

</details>

<details>
<summary><b>Local development with Docker Compose</b></summary>

<br>

```bash
# Set the required database, API, audit, encryption, and Grafana credentials in .env
docker compose up -d
# API     → http://localhost:8000
# Grafana → http://localhost:3000  (log in with GRAFANA_PASSWORD)
```

</details>

### Data backend and queue modes

| Component | Default | Alternative | Notes |
| :-------- | :------ | :---------- | :---- |
| **Database** | **SQLite** with WAL for local use and supervised single-process pilots | **PostgreSQL** via `ISHASTRA_DATABASE_URL` and the `postgres` extra | The documented production baseline is the single-host Compose deployment. An experimental Patroni + etcd + HAProxy profile has an automated failover test; it is not a production HA guarantee |
| **Queue** | **`inprocess`** (in-process) in development; production queue selection follows the configured backend | **`sqlite`**, **`postgres`**, **`redis-streams`**, **`k8s-jobs`** via `ISHASTRA_QUEUE_MODE` | Durable queues do not establish support for multi-host deployment. `k8s-jobs` is experimental. See [ARCHITECTURE.md](ARCHITECTURE.md#deployment-constraints) |

Switching to a durable queue takes one variable: `ISHASTRA_QUEUE_MODE=sqlite` keeps
queued work across restarts without adding Redis or PostgreSQL to the host.

## Extend and integrate

<details>
<summary><b>Third-party adapters (plugins)</b></summary>

<br>

Adapters plug in without forking the project. Publish one under the `ishastra.adapters` entry-point group and it becomes available to profiles:

```toml
[project.entry-points."ishastra.adapters"]
my-probe = "my_package.adapters:MyProbe"
```

A plugin can add an adapter id but cannot replace a built-in one.

> [!CAUTION]
> Third-party adapters are opt-in. Set `ISHASTRA_ALLOW_PLUGINS=1` only for packages you trust: plugins run in-process and can open network connections without the Scope Gate.

</details>

<details>
<summary><b>Job notifications (webhooks &amp; Slack)</b></summary>

<br>

Set `ISHASTRA_NOTIFY_WEBHOOK_URL` to POST a JSON summary (job, target, state, verdict, severity counts) whenever a job finishes. The same body carries Slack `text` and `blocks`, so a Slack incoming webhook renders it as a formatted card while other receivers read the structured fields.

- Destinations must be public https URLs
- Set `ISHASTRA_WEBHOOK_SECRET` to add an `X-Ishastra-Signature: sha256=…` HMAC header so the receiver can verify the payload

</details>

<details>
<summary><b>Organizations and teams (free, no seat limit)</b></summary>

<br>

An organization is a shared workspace: its members see the same assessments and
findings without sharing an API key. Every feature is free and unlimited — the
`pricing` module defines one tier and no gating.

```bash
# Create an organization (the creator becomes org_admin)
curl -X POST http://localhost:8000/api/v2/orgs \
  -H "Authorization: Bearer $ISHASTRA_API_KEY" -H 'Content-Type: application/json' \
  -d '{"name":"Acme Security"}'

# Add members and teams; roles: viewer < team_member < org_member < team_lead < org_admin
curl -X POST http://localhost:8000/api/v2/orgs/<org_id>/members \
  -H "Authorization: Bearer $ISHASTRA_API_KEY" -H 'Content-Type: application/json' \
  -d '{"user_id":"<member-key-tenant>","role":"org_member"}'

# Bind an assessment to the workspace so the whole team can see it
curl -X POST http://localhost:8000/api/assess \
  -H "Authorization: Bearer $ISHASTRA_API_KEY" -H 'Content-Type: application/json' \
  -d '{"target":"https://staging.example.com","profile":"web","org_id":"<org_id>"}'
```

| Role | Read the workspace | Submit, cancel, retry, triage | Manage teams and members |
| :--- | :----------------: | :--------------------------: | :----------------------: |
| `viewer` | Yes | No | No |
| `team_member` | Yes | No | No |
| `org_member` | Yes | Yes | No |
| `team_lead` | Yes | Yes | Yes (teams) |
| `org_admin` | Yes | Yes | Yes |

The submitter always keeps access to their own job, whatever their role. Team
and org tables are created automatically at startup; no migration step.

</details>

## Documentation

| Guide | Description |
| :---- | :-- |
| [Quick Start](docs/quickstart/local-dev.md) | Install and run your first assessment |
| [Architecture](ARCHITECTURE.md) | System design and deployment constraints |
| [Scope Gate Deep Dive](docs/scope-gate/concepts.md) | How authorization decisions are made |
| [Adapter Development](docs/adapters/custom.md) | Build your own adapter |
| [Ecosystem](docs/ecosystem.md) | How nuclei, ZAP, Trivy, Semgrep and OpenVAS fit, and how to import their results |
| [Deployment Guide](DEPLOYMENT.md) | Deploy the production stack |
| [Production Deployment & Readiness](docs/quickstart/production.md) | What to know before promising uptime |
| [Free-Tier Deployment](docs/deployment/free-tier.md) | The free-tier deployment path |
| [API Reference](docs/api/authentication.md) | Authentication and endpoints |
| [Compliance Mapping](docs/compliance/nist.md) | NIST 800-53 control crosswalk |

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for:

- Development setup
- Code style (`ruff`, `mypy`)
- Testing requirements
- PR process


## Security

- [Security Policy](SECURITY.md): vulnerability disclosure
- [Security Review](docs/security-review.md): review checklists and outbound connection audit
- [Threat Model](docs/security/threat-model.md): assets, trust boundaries, attacker model and explicit limits
- [Detailed Threat Model](docs/security/threat-model.md): mitigations, key custody and residual risk
- [Key Management](docs/security/key-management.md): signing, custody, rotation and offline verification
- [Standalone Scope Gate](docs/scope-gate/standalone.md): small public API and example
- [TLA+ Verification](docs/scope-gate/tla-verification.md): model-checked invariants and their limit
- [Auditor Walkthrough](docs/runbooks/auditor-10-minute-walkthrough.md): signed bundle and offline verification


## Limitations

These are stated so nobody builds against guarantees that do not exist. The
full list lives in [CLAIMS.md](CLAIMS.md).

- **Single-host is the supported PostgreSQL production baseline.** An
  experimental Patroni + etcd + HAProxy Docker profile
  (`deploy/ha/postgres-patroni/`) passed an automated leader-kill test on
  2026-12-20: the queued job was reclaimed and completed once. It is single-host
  Docker, not a cross-host or measured RTO/RPO deployment, and has no soak or
  external audit. The Kubernetes chart has an experimental app-tier overlay
  (`values-ha.yaml`) and an external-HA-data overlay (`values-ha-data.yaml`);
  it does not deploy etcd/Patroni, and no live Kubernetes cluster failover test
  runs in CI. See [multi-node HA](docs/operations/multi-node-ha.md) and
  [failover](docs/runbooks/failover.md).
- **SQLite is for local use and supervised pilots.** PostgreSQL is the
  documented production database. The Helm chart does not provide database
  failover; point it at an external HA endpoint if needed. App-tier failover is
  covered by a PostgreSQL integration test; the Patroni failover test is a
  local script, not a CI job.
- **No third-party security audit or certification.** TLA+ model checking of
  the address policy (6 invariants, 21,458,641 states generated) and the
  worker lease/capability/egress model (3,803,303 states generated), plus
  adversarial tests, are evidence, not a penetration test or production proof.
  The models exclude liveness, real clocks, etcd/Patroni consensus, PostgreSQL
  SQL, network partitions, redirects and adapters. No SOC 2, ISO 27001, or PCI
  DSS certificate.
- **Compliance docs are control mappings, not certifications.**
  `docs/compliance/*` maps controls to features; no auditor-issued certificate
  exists. The active Node.js runtime includes automated accuracy and brand
  hygiene checks (`GET /api/compliance/verify`, `20/20`) for NTA Byelaw 2077,
  NRB CRG 2023, NCSP 2023, and regional Asian frameworks, though independent
  auditor sign-off is still required.
- **Standalone Node.js runtime stores state in memory.** Connect a persistent
  database (e.g., PostgreSQL / Cloud SQL) and configure fixed signing secrets
  (`ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_BUNDLE_SECRET`,
  `ISHASTRA_LICENSE_SECRET`, `ISHASTRA_PASSPORT_SECRET`) before production use.
  Seeded Trust Passport and roll-call records are marked as **Sample**.
- **Compose is network-contained, not per-assessment isolated.** Docker
  networks block direct target egress from the API, and PostgreSQL queue
  consumers issue job-bound gateway capability tokens. Assessments share the
  API process; Kubernetes Jobs provide separate pods with runtime isolation
  and NetworkPolicy controls.
- **No multi-node performance data.** Single-machine baselines exist in
  [docs/reliability.md](docs/reliability.md), including a 1-hour CI paced soak
  (67,118 jobs, 18.65 jobs/s, 0 failed, 0 timed out). A 1-hour Locust 100-VU
  soak runs in CI on `main` and release tags. There is no multi-node capacity
  commitment.
- **`k8s-jobs` queue is experimental.** Integration tests exist but are skipped
  without a cluster. Not the default queue mode.
- **`redis-streams` queue mode needs a live Redis to test.** Its integration
  test runs with the PostgreSQL CI job and skips only when no Redis is
  reachable.
- **Not on npm/PyPI yet.** Run directly from the repository or build the Docker image.
- **No storage quotas or artifact lifecycle enforcement.** The platform does
  not enforce per-tenant disk quotas or artifact retention states; disk-full
  writes surface as ordinary I/O errors. The enforced limits are the evidence
  bundle ceiling, API request-body limits, the worker queue bound, and the
  worker RSS check.

Alert dispositions and release evidence are public:
[alert triage](docs/security/alert-triage.md),
[supply chain](docs/supply-chain.md), [TLA+ invariant map](docs/tla/invariant-test-map.md).

## License

Released under the **Apache-2.0** license. See [LICENSE](LICENSE). Use is limited to authorized testing; see [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md). Community support policy: [SUPPORT.md](SUPPORT.md). Legal pages: [Terms of Service](docs/legal/terms.md) and [Privacy Policy](docs/legal/privacy.md).

## Community

- **Questions and ideas:** [GitHub Discussions](https://github.com/hacker-194/IshAstra/discussions)
- **Bugs and requests:** [GitHub Issues](https://github.com/hacker-194/IshAstra/issues)

## Repository metadata suggestions

Suggested GitHub repository description:

> Authorization-first security assessment, audit-evidence, and supply-chain Trust Passport platform with signed scopes, tamper-evident audit chains, Safe-Harbor permits, and Nepal/Asia compliance mappings.

Suggested topics: `security`, `security-tools`, `authorization`, `scope-gate`,
`penetration-testing`, `vulnerability-assessment`, `nodejs`, `express`,
`compliance`, `trust-passport`, `nepal`, `ed25519`.

---

Authorization-first. Bilingual EN/नेपाली (`इशअस्त्र`). Open source under Apache-2.0.
