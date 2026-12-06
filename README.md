<div align="center">

<img src="./assets/banner.svg" alt="IshAstra — Authorization-First Security Assessment Platform" width="100%">

<br>

### 🛡️ Authorization is enforced before every outbound connection IshAstra makes.

<br>

[![License](https://img.shields.io/github/license/hacker-194/IshAstra?style=for-the-badge&color=2563eb)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/hacker-194/IshAstra/ci.yml?style=for-the-badge&label=CI&logo=githubactions&logoColor=white)](https://github.com/hacker-194/IshAstra/actions)
[![Python](https://img.shields.io/badge/python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Kubernetes](https://img.shields.io/badge/kubernetes-1.25%2B-326CE5?style=for-the-badge&logo=kubernetes&logoColor=white)](https://kubernetes.io)

[![TLA+](https://img.shields.io/badge/TLA%2B-model--checked-8b5cf6?style=flat-square)](docs/scope-gate/tla-verification.md)
[![Ed25519](https://img.shields.io/badge/evidence-Ed25519--signed-0ea5e9?style=flat-square)](#signed-evidence-bundles)
[![SARIF](https://img.shields.io/badge/reports-SARIF-22c55e?style=flat-square)](#why-ishastra)
[![Status](https://img.shields.io/badge/status-4.0.0-22c55e?style=flat-square)](docs/quickstart/production.md)
[![Stars](https://img.shields.io/github/stars/hacker-194/IshAstra?style=flat-square&logo=github&color=eab308)](https://github.com/hacker-194/IshAstra/stargazers)

<p>
  <a href="#try-it-in-one-command"><b>Quick start</b></a> &nbsp;·&nbsp;
  <a href="#why-ishastra"><b>Why IshAstra</b></a> &nbsp;·&nbsp;
  <a href="#architecture"><b>Architecture</b></a> &nbsp;·&nbsp;
  <a href="#deployment"><b>Deployment</b></a> &nbsp;·&nbsp;
  <a href="#documentation"><b>Docs</b></a> &nbsp;·&nbsp;
  <a href="#security"><b>Security</b></a> &nbsp;·&nbsp;
  <a href="#contributing"><b>Contributing</b></a>
</p>

<img src="./assets/divider.svg" alt="" width="100%">

<table>
  <tr>
    <td align="center" width="25%"><h2>6</h2><sub>TLA+ invariants</sub></td>
    <td align="center" width="25%"><h2>6</h2><sub>TLA+ invariants verified</sub></td>
    <td align="center" width="25%"><h2>3</h2><sub>default-deny gate layers</sub></td>
    <td align="center" width="25%"><h2>$0</h2><sub>Apache-2.0 licensed</sub></td>
  </tr>
</table>

</div>

## Why IshAstra

Most scanners ask *"what can I find?"* IshAstra asks **"am I allowed to touch this?"** first, and proves the answer afterwards.

<table>
  <tr>
    <td width="33%" valign="top">
      <h3>🛡️ Default-deny</h3>
      The Scope Gate validates URL/host, DNS/IP and pinned destinations. External tools have different enforcement paths, and a configured gateway URL alone is not an end-to-end guarantee. The single-host Compose deployment blocks direct target egress; remote assessments remain unavailable until workers issue the gateway's per-job capabilities.
    </td>
    <td width="33%" valign="top">
      <h3>🔐 Tenant isolation</h3>
      API-key tenant isolation, with per-task scope binding through <code>ContextVar</code>s, keeps tenants apart.
    </td>
    <td width="33%" valign="top">
      <h3>⛓️ Audit chain</h3>
      Every gate decision is receipted in a cryptographic chain that is tamper-evident and verifiable offline. It supports evidence collection for control mapping; it is not a certification.
    </td>
  </tr>
  <tr>
    <td width="33%" valign="top">
      <h3>📜 Policy-as-code</h3>
      Express scope as code with CIDR, ASN and geo rules in a signed scope file. The gate refuses anything else.
    </td>
    <td width="33%" valign="top">
      <h3>🌐 DNS-rebinding proof</h3>
      Hostnames are resolved, every IP is validated, and the connection is pinned to the single approved destination.
    </td>
    <td width="33%" valign="top">
      <h3>🧰 Real tools</h3>
      Runs Nuclei, nmap, SQLMap and Nikto through adapters that re-check the gate and emit normalized findings.
    </td>
  </tr>
</table>

<details>
<summary><b>📊 How IshAstra compares</b></summary>

<br>

| Feature                           | **IshAstra** | Nuclei | Trivy | OWASP ZAP | OpenVAS |
| --------------------------------- | :----------: | :----: | :---: | :-------: | :-----: |
| **Default-deny authorization**    |      ✅      |   ❌   |  ❌   |    ❌     |   ❌    |
| **API-key tenant isolation**      |      ✅      |   ❌   |  ❌   |    ❌     |   ❌    |
| **Cryptographic audit chain**     |      ✅      |   ❌   |  ❌   |    ❌     |   ❌    |
| **SARIF + compliance reports**    |      ✅      |   ✅   |  ✅   |    ✅     |   ✅    |
| **Runs Nuclei / nmap / SQLMap**   |      ✅      |   ✅   |  ❌   |    ❌     |   ❌    |
| **Policy-as-code (CIDR+ASN+Geo)** |      ✅      |   ❌   |  ❌   |    ❌     |   ❌    |
| **DNS rebinding protection**      |      ✅      |   ❌   |  ❌   |    ❌     |   ❌    |
| **Free-tier deployable**          |      ✅      |   ✅   |  ✅   |    ❌     |   ❌    |
| **TLA+ model-checked**            |      ✅      |   ❌   |  ❌   |    ❌     |   ❌    |

</details>

## Try it in one command

```bash
git clone https://github.com/hacker-194/IshAstra.git
cd IshAstra
python3 -m venv .venv && . .venv/bin/activate
pip install -c constraints.txt -e .
ishastra demo
```

The demo writes its own Ed25519-signed scope (localhost only), generates an admin key, uses SQLite, and prints the URL plus the key you paste into the top bar. Nothing outside `.ishastra-demo/` is touched.

### Drop it into CI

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
    API["🌐 REST API<br/>FastAPI"] --> Q["📬 Job queue<br/>in-process · Redis Streams · k8s-jobs"]
    Q --> W["⚙️ Assessment worker<br/>threaded pool"]

    subgraph GATE["🛡️ Scope Gate: default-deny authorization"]
        direction LR
        L1["Layer 1<br/>URL / Host"] --> L2["Layer 2<br/>DNS / IP policy"] --> L3["Layer 3<br/>Pinned destination"]
        L3 -.-> OBS["👁️ Observer<br/>IshAstra Proof"]
    end

    W --> GATE

    subgraph AD["🧰 Adapter framework"]
        direction LR
        HTTP["HTTP probe"]
        CRAWL["Crawler"]
        DYN["Dynamic validation"]
        EXT["External<br/>nmap · Nuclei · SQLMap · Nikto"]
    end

    GATE --> AD
    AD --> F["📊 Findings engine<br/>Normalize → Dedupe → Redact → Persist (SQLite) → Export"]
```

> Every adapter re-checks the Scope Gate internally, so a misbehaving adapter can't bypass authorization.

## Security spine

| Component | What it does | Key property |
| :-------- | :----------- | :----------- |
| **Capability tokens** | Ed25519-signed tokens (TTL ≤ 900 s) carrying tenant, engagement, targets, pinned IPs, allowed ports/protocols/tools, budget | Signed and verifiable offline; token issuance is not wired into the production queue worker |
| **Egress gateway** | CONNECT proxy that validates supplied capability tokens | Default-deny with allow/deny receipts; production scans are not currently wired to provide tokens |
| **Evidence signing** | Canonical JSON + Ed25519 manifest; SHA-256 pinned members | Tamper-evident; offline verification; supports control-mapping evidence |

```mermaid
flowchart LR
    CAP["🔐 Capability<br/>Token (Ed25519)"] --> EG["🌐 Egress<br/>Gateway (component)"]
    EG -. "not wired to queue worker" .-> TOOLS["Nuclei · nmap · HTTP"]
    TOOLS --> ES["✍️ Evidence<br/>Signing"]
    ES --> BUNDLE["📦 Signed<br/>evidence.zip"]
```

## Core innovations

### 1. Scope Gate: default-deny authorization

<sub><code>src/ishastra/core/scope.py</code></sub>

```mermaid
flowchart LR
    R(["Outbound<br/>request"]) --> L1{"Layer 1<br/>URL · host · port<br/>in scope?"}
    L1 -- "no" --> D1["⛔ DENY"]
    L1 -- "yes" --> L2{"Layer 2<br/>every resolved IP<br/>authorized?"}
    L2 -- "no" --> D2["⛔ DENY"]
    L2 -- "yes" --> L3["Layer 3<br/>pin destination<br/>scheme · host · port · IP"]
    L3 --> OK(["✅ ALLOW<br/>connect to pinned IP only"])
    D1 -.-> PR["⛓️ Receipt in audit chain"]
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
- **TLA+ verified:** 6 invariants verified (model-checked over authorized scopes)

### 2. Break-glass dual approval

<sub><code>src/ishastra/core/scope_breakglass.py</code></sub>

Emergency authorization with a dual-approval workflow. Time-bounded, audited and metrics-instrumented.

### 3. IshAstra Proof: cryptographic audit chain

```mermaid
flowchart LR
    G["🔑 Grant<br/>authorized scope"] --> GT["🛡️ Gate<br/>allow / deny"] --> P["⛓️ Proof<br/>receipt in chain"] --> V["✅ Verify<br/>offline"]
```

Every gate decision is receipted. The chain is **tamper-evident** and **verifiable offline**. It supports evidence collection for control mapping; it is not a certification.

### 4. Adapter framework: real tools, normalized output

- **Built-in:** HTTP Probe, Crawler, Dynamic Validation
- **External:** nmap, Nuclei, SQLMap, Nikto
- All adapters re-check the Scope Gate internally
- **Enforcement modes:** `proxy` (routed through CONNECT gateway, e.g., Nuclei), `firewall` (host nftables), `none` (direct execution with in-process gate re-check)

| Adapter | Enforcement | Notes |
| :------ | :---------- | :---- |
| HTTP Probe | `proxy` | All requests through gateway |
| Nuclei | `proxy` | Runs via `--proxy` flag |
| nmap | `none` | Direct execution; gateway logic tested but path not proxied |
| SQLMap | `none` | Direct execution; in-process gate re-check |
| Nikto | `none` | Direct execution; in-process gate re-check |

## Signed evidence bundles

`ishastra bundle` packages everything an auditor needs into one zip. The manifest is **Ed25519-signed** and every member is **SHA-256 pinned**. Verification is offline, and any member that was edited, added or removed after signing is rejected.

```mermaid
flowchart LR
    A["Job result"] --> M
    B["Findings<br/>SARIF"] --> M
    C["HTML report"] --> M
    D["Audit-chain<br/>entries"] --> M
    E["Exact scope<br/>document"] --> M
    M["✍️ Signed manifest<br/>Ed25519 · SHA-256 pinned"] --> Z["📦 evidence.zip"]
    Z --> VF["✅ Offline verify<br/>tampering rejected"]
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
cp .env.example .env
# Set the required database, API, audit, encryption, and Grafana credentials in .env
docker compose up -d
# API     → http://localhost:8000
# Grafana → http://localhost:3000  (log in with GRAFANA_PASSWORD)
```

</details>

### Data backend and queue modes

| Component | Default | Alternative | Notes |
| :-------- | :------ | :---------- | :---- |
| **Database** | **SQLite** with WAL for local use and supervised single-process pilots | **PostgreSQL** via `ISHASTRA_DATABASE_URL` and the `postgres` extra | The documented production baseline is the single-host Compose deployment. No multi-host HA or automatic failover is supported |
| **Queue** | **`in-process`** in development; production queue selection follows the configured backend | **`sqlite`**, **`postgres`**, **`redis-streams`**, **`k8s-jobs`** via `ISHASTRA_QUEUE_MODE` | Durable queues do not establish support for multi-host deployment. `k8s-jobs` is experimental. See [ARCHITECTURE.md](ARCHITECTURE.md#deployment-constraints) |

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
| `viewer` | ✅ | ❌ | ❌ |
| `team_member` | ✅ | ❌ | ❌ |
| `org_member` | ✅ | ✅ | ❌ |
| `team_lead` | ✅ | ✅ | ✅ teams |
| `org_admin` | ✅ | ✅ | ✅ |

The submitter always keeps access to their own job, whatever their role. Team
and org tables are created automatically at startup; no migration step.

</details>

## Documentation

| | Guide | |
| :-: | :---- | :-- |
| 🚀 | [Quick Start](docs/quickstart/overview.md) | Install and run your first assessment |
| 🏗️ | [Architecture](ARCHITECTURE.md) | System design and deployment constraints |
| 🛡️ | [Scope Gate Deep Dive](docs/scope-gate/concepts.md) | How authorization decisions are made |
| 🔌 | [Adapter Development](docs/adapters/custom.md) | Build your own adapter |
| 🌍 | [Ecosystem](docs/ecosystem.md) | How nuclei, ZAP, Trivy, Semgrep and OpenVAS fit, and how to import their results |
| 📦 | [Deployment Guide](DEPLOYMENT.md) | Deploy beyond the demo |
| 🏭 | [Production Deployment & Readiness](docs/quickstart/production.md) | What to know before promising uptime |
| 💸 | [Free-Tier Deployment](docs/deployment/free-tier.md) | The $0/month path |
| 🔑 | [API Reference](docs/api/authentication.md) | Authentication and endpoints |
| 📋 | [Compliance Mapping](docs/compliance/overview.md) | Compliance overview |

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for:

- 🧑‍💻 Development setup
- 🎨 Code style (`ruff`, `mypy`)
- 🧪 Testing requirements
- 🔀 PR process

<a href="https://github.com/hacker-194/IshAstra/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=hacker-194/IshAstra" alt="Contributors">
</a>

## Security

- 🔒 [Security Policy](SECURITY.md): vulnerability disclosure
- 🔍 [Security Review](docs/security-review.md)
- 📐 [TLA+ Verification](docs/scope-gate/tla-verification.md)



## Limitations

These are stated so nobody builds against guarantees that do not exist. The
full list lives in [CLAIMS.md](CLAIMS.md).

- **Single-host production baseline.** The PostgreSQL Compose deployment has
  no HA, automatic failover, or multi-host operational guarantee. See
  [multi-node HA](docs/operations/multi-node-ha.md), which explicitly states
  that topology is unsupported.
- **SQLite is for local use and supervised pilots.** PostgreSQL is the
  documented single-host production baseline; multi-host deployment and
  failover are not supported.
- **No third-party security audit or certification.** TLA+ model checking (6
  invariants, 21.4M states) and adversarial tests are evidence, not a
  penetration test. No SOC 2, ISO 27001, or PCI DSS certificate.
- **Compliance docs are control mappings, not certifications.**
  `docs/compliance/*` maps controls to features; no auditor-issued certificate
  exists.
- **Compose is network-contained, not per-assessment isolated.** Docker
  networks block direct target egress from the API, and PostgreSQL queue
  consumers issue job-bound gateway capability tokens. Assessments share the
  API process; Kubernetes Jobs provide separate pods with runtime isolation
  and NetworkPolicy controls.
- **No multi-node performance data.** Single-machine baselines exist in
  [docs/reliability.md](docs/reliability.md), including a 1-hour CI paced soak
  (67,118 jobs, 18.65 jobs/s, 0 failed, 0 timed out). The Locust 100-VU soak
  has not run.
- **`k8s-jobs` queue is experimental.** Integration tests exist but are skipped
  without a cluster. Not the default queue mode.
- **`redis-streams` queue mode needs a live Redis to test.** Its integration
  test runs with the PostgreSQL CI job and skips only when no Redis is
  reachable.
- **Not on PyPI yet.** Install from the repository or build the wheel.
- **No storage quotas or artifact lifecycle enforcement.** The platform does
  not enforce per-tenant disk quotas or artifact retention states; disk-full
  writes surface as ordinary I/O errors. The enforced limits are the evidence
  bundle ceiling, API request-body limits, the worker queue bound, and the
  worker RSS check.

Baseline findings, alert dispositions and release evidence are public:
[AUDIT.md](AUDIT.md), [alert triage](docs/security/alert-triage.md),
[supply chain](docs/supply-chain.md), [TLA+ invariant map](docs/tla/invariant-test-map.md).

## License

Released under the **Apache-2.0** license. See [LICENSE](LICENSE). Use is limited to authorized testing; see [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md). Community support policy: [SUPPORT.md](SUPPORT.md).

## Community

- 💬 **Questions and ideas:** [GitHub Discussions](https://github.com/hacker-194/IshAstra/discussions)
- 🐛 **Bugs and requests:** [GitHub Issues](https://github.com/hacker-194/IshAstra/issues)

<br>

<div align="center">

<img src="./assets/divider.svg" alt="" width="100%">

Authorization-first. Audit-ready. Open source under Apache-2.0.

<br>

[Star this repo](https://github.com/hacker-194/IshAstra) &nbsp;·&nbsp; [Report a bug](https://github.com/hacker-194/IshAstra/issues) &nbsp;·&nbsp; [Join the discussion](https://github.com/hacker-194/IshAstra/discussions)

</div>
