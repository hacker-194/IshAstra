<div align="center">

# IshAstra · इशअस्त्र
### Authorized Security Assessment, Audit Evidence and Compliance Platform

[![Node.js Version](https://img.shields.io/badge/node-%3E%3D22.0.0-brightgreen.svg)](https://nodejs.org/)
[![PostgreSQL](https://img.shields.io/badge/database-PostgreSQL%2015%2B-blue.svg)](https://www.postgresql.org/)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Status](https://img.shields.io/badge/status-Beta%204.0.2-orange.svg)](ROADMAP.md)

</div>

---

## Overview

IshAstra is a security assessment platform for regulated organizations, financial institutions and telecom operators in Nepal and Asia. Every assessment must match a written, default-deny scope. Each action is written to a hash-chained audit log. Findings are mapped to NTA Byelaw 2077, NRB CRG 2023, NCSP 2023 and regional Asian frameworks. The platform also signs evidence bundles, Trust Passports and Safe-Harbor testing permits.

---

## Architecture

Each request is authenticated, checked against a default-deny scope policy, and sent through a pinned socket that blocks SSRF and DNS rebinding. Results are written to the audit ledger.

```mermaid
flowchart TD
    subgraph Tier1 ["1. Access and Ingestion"]
        UI["Web Console<br/>(Bilingual EN/नेपाली SPA)"]
        CI["CI/CD Automation<br/>(SARIF / CLI Ingestion)"]
    end

    subgraph Tier2 ["2. Edge Security"]
        SecHeaders["Perimeter Guard<br/>(CSP, HSTS, X-Frame-Options, Rate Limiting)"]
        AuthMFA["Identity Verification<br/>(Firebase ID Token · SHA-256 API Key · TOTP MFA)"]
    end

    subgraph Tier3 ["3. Policy, Scope and SSRF Enforcement"]
        ScopeGate{"Scope Gate<br/>(Default-Deny Policy)"}
        SSRF["SSRF Guard and IP Pinning<br/>(RFC 1918 / 169.254 Block · DNS Pre-Validation)"]
    end

    subgraph Tier4 ["4. Live Assessment and Compliance Mapping"]
        Scanners["Built-In Checks<br/>(10 Scope-Gated Checks + Optional External Binaries)"]
        Matrix["Compliance Engine<br/>(NTA 2077 · NRB CRG 2023 · NCSP · Asian Frameworks)"]
    end

    subgraph Tier5 ["5. Audit Ledger and Persistence"]
        DB[("PostgreSQL 15+ / Drizzle ORM<br/>(Multi-Tenant Isolation · State Snapshots)")]
        AuditChain["Hash-Chained Audit Ledger<br/>(prev_hash to chain_hash)"]
        Artifacts["Signed Token Engine<br/>(PASSPORT.* · PERMIT.* · ATTEST.*)"]
    end

    UI --> SecHeaders
    CI --> SecHeaders
    SecHeaders --> AuthMFA
    AuthMFA --> ScopeGate

    ScopeGate -->|"Out of Scope (HTTP 403)"| AuditChain
    ScopeGate -->|"Authorized Target"| SSRF

    SSRF --> Scanners
    Scanners --> Matrix

    Matrix --> DB
    Matrix --> AuditChain
    DB --> Artifacts
```

---

## Assessment Lifecycle

```mermaid
sequenceDiagram
    autonumber
    actor Client as Operator / CI Pipeline
    participant Edge as API Gateway and Auth
    participant Scope as Scope Gate
    participant SSRF as SSRF Guard (DNS Pin)
    participant Engine as Assessment Engine
    participant Ledger as PostgreSQL and Audit Chain

    %% Phase 1: Ingestion and Auth
    Note over Client,Edge: Phase 1: Ingestion and Auth
    Client->>Edge: POST /api/assess { target, profile }
    Edge->>Edge: Verify Firebase Bearer token / API Key hash and rate limits

    %% Phase 2: Scope Gate Authorization
    Note over Edge,Scope: Phase 2: Scope Gate Check (Default-Deny)
    Edge->>Scope: checkScopeGate(target, tenant_scope)

    alt Target Out of Scope
        Scope-->>Edge: Rejected (Out of Scope / Excluded)
        Edge->>Ledger: appendAudit({ event: "scope_gate_denied", target })
        Edge-->>Client: 403 Forbidden (Audit Logged)
    else Target Authorized
        Scope-->>Edge: Approved (Matched Include Rule)
        Edge->>Ledger: appendAudit({ event: "assessment_started", target })

        %% Phase 3: Network Execution
        Note over Edge,SSRF: Phase 3: SSRF-Guarded Execution
        Edge->>SSRF: resolvePublicTarget(target)
        SSRF->>SSRF: Resolve DNS and verify (block RFC 1918 / loopback / cloud metadata)
        SSRF->>Engine: Connect via pinned socket IP
        Engine-->>Edge: Raw probe results and technology banners

        %% Phase 4: Compliance and Ledger Persistence
        Note over Edge,Ledger: Phase 4: Synthesis, Compliance and Audit Commit
        Edge->>Edge: Map findings to NTA Byelaw 2077 and NRB CRG 2023 rules
        Edge->>Ledger: Store findings, upsert job and update cluster revision
        Edge->>Ledger: Compute chain_hash = HMAC(prev_hash, payload)
        Edge-->>Client: 201 Created (Full Report, Remediation SLAs and SARIF 2.1.0)
    end
```

---

## Security Controls

| Security Control | Implementation Details |
|---|---|
| **Default-Deny Scope Gate** | Every assessment target, passport probe, and adapter call is checked against explicit `include`/`exclude` patterns, `allowed_ports`, policy revocation, and `expires_at` (`lib/scope_gate.js`). Unauthorized requests receive HTTP `403` and emit an audited `scope_gate_denied` record. |
| **SSRF, Proxy and Network Guard** | `lib/ssrf_guard.js`, `lib/egress_proxy.js`, and `lib/network_guard.js` restrict destinations to `http:`/`https:`, block RFC 1918/loopback/link-local (`169.254.169.254`)/CGNAT/private IPv6, pin DNS IPs, enforce runtime `AsyncLocalStorage` / preload hooks (`net.connect`, `dns.lookup`, `fetch`), route external scanner HTTP traffic through a scoped egress proxy that blocks out-of-scope redirects (`403`), and pass `nmap -n`, `nuclei -dr`, and `sqlmap --ignore-redirects`. |
| **Fail-Closed Audit and Durable Queue** | `executeAssessmentCore` commits `assessment_started`/`assessment_queued` via `appendAuditStrict` before any outbound probe executes (`HTTP 503` on failure). Jobs (`async: true` or in-flight) survive restarts via PostgreSQL or `lib/job_queue.js` and re-validate scope expiry and policy revocation before resuming. |
| **Authentication and Tenant Isolation** | Server-side Firebase ID token verification; SHA-256 hashed API keys; per-workspace RFC 6238 TOTP MFA with `scrypt` recovery codes; workspace-isolated jobs, findings, audit reads, compliance counts, and retest credits. |
| **Signed Artifacts and Reports** | Purpose-separated HMAC-SHA256 canonical JSON signatures for evidence bundles (`POST /api/evidence/verify`), executive reports (`POST /api/reports/executive/verify`), Trust Passports, Roll-Call attestations, Safe-Harbor permits (`PERMIT.*` with revocation list), and offline licenses. |

---

## Quick Start

Requires **Node.js 22 or newer** (Node.js 22 LTS or 24 tested).

```bash
# 1. Clone the repository
git clone https://github.com/hacker-194/IshAstra.git
cd IshAstra

# 2. Install dependencies
npm ci

# 3. Initialize environment configuration
cp .env.example .env

# 4. Run lint and the full test suite
npm run lint
npm test

# 5. Run the localhost pilot flow (approve scope, scan, block out-of-scope target, verify signed report)
npm run demo:pilot

# 6. Or start the server on port 3000 (also via ./bin/ishastra.mjs start)
npm start
```

Open `http://localhost:3000` in a browser. If PostgreSQL environment variables are omitted, IshAstra stores runtime jobs in `.ishastra-jobs.json` (`ISHASTRA_JOB_QUEUE_FILE`) and keeps workspace collections in memory.

### Live Authorized Check

Use the built-in profiles for a fast, safe check of an owned or permitted target:

1. Create a scope JSON file with only the allowed host and port. Set `ISHASTRA_SCOPE_FILE=/path/to/scope.json` and restart the server.
2. Call `POST /api/assess` with `{"target":"https://your-site.example/","profile":"quick-evidence"}`.
3. Run `{"profile":"api-deep"}` for built-in crawl, OpenAPI, authz, SSRF-surface, dynamic, and exposure checks. It needs no external scanner binaries.

If the site returns a Cloudflare, Vercel, or AWS WAF challenge, IshAstra returns `mode: "challenge_blocked"` and does not score challenge-page headers. Remaining checks are skipped for that job. Retry later from an allowed network.

### Install From a Release

Each GitHub release provides three files:

- `ishastra-4.0.2.tgz` — npm package for global install (replace the version number for newer releases).
- `ishastra-v4.0.2.tar.gz` — source archive.
- `SHA256SUMS` — SHA-256 checksums for both archives.

Install the npm package and start the server:

```bash
npm install -g ./ishastra-4.0.2.tgz
ishastra start
```

Or extract the source archive and run it directly:

```bash
tar -xzf ishastra-v4.0.2.tar.gz
cd ishastra-4.0.2
cp .env.example .env
npm ci
npm start
```

Check the checksum first with `sha256sum -c SHA256SUMS` in the download folder. Docker users can build the included `Dockerfile`: `docker build -t ishastra:4.0.2 . && docker run -p 127.0.0.1:3000:3000 --env-file .env ishastra:4.0.2`.

### Regulatory Controls API

Clause-level mapping for NRB CRG 2023 and NTA Byelaw 2077, posture score, drift alerts, incident report drafts, and a read-only Auditor Portal:

- `GET /api/controls`, `GET /api/controls/status`, `GET /api/controls/:controlId` — control registry and per-workspace evaluation.
- `POST /api/controls/attest` — evaluate controls and return a signed control bundle (`ISHASTRA_BUNDLE_SECRET`).
- `POST /api/controls/crosswalk` — map evidence to controls across frameworks.
- `POST /api/controls/auditor/link`, `GET /api/controls/auditor/:token` — time-limited read-only auditor link (signed with `ISHASTRA_AUDIT_HMAC_KEY`).
- `POST /api/controls/auditor/verify` — verify a signed bundle without workspace access.
- `GET /api/posture`, `GET /api/drift` — posture score and drift alerts.
- `POST /api/incidents`, `GET /api/incidents`, `GET /api/incidents/:id`, `GET /api/incidents/:id/report` — incident records and NRB report drafts (HTML or JSON).

> **Compliance note:** Control texts and clause mappings are informational. A qualified compliance officer must confirm the clause wording and evidence rules. The system does not file reports to a regulator automatically.

---

## Production Deployment (PostgreSQL and Docker)

1. Configure production secrets (`ISHASTRA_API_KEY`, `ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_BUNDLE_SECRET`, `ISHASTRA_PASSPORT_SECRET`), a sign-in allowlist (`ISHASTRA_ALLOWED_EMAILS` or `ISHASTRA_ALLOWED_DOMAINS`), and PostgreSQL connection variables in `.env`.
2. Run database migrations and preflight checks:
   ```bash
   npm run db:migrate
   npm run preflight
   ```
3. Start the application with Docker Compose:
   ```bash
   docker compose up -d --build
   curl -fsS http://localhost:3000/api/ready
   ```

See [DEPLOYMENT.md](DEPLOYMENT.md) for PostgreSQL backup and restore scripts (`scripts/backup-db.sh`, `scripts/restore-db.sh`) and TLS termination (`examples/Caddyfile`).

---

## Documentation

| Guide | Description |
|---|---|
| [Architecture](ARCHITECTURE.md) | Component breakdown, data flow, DB locking, and schema |
| [Deployment Operations](DEPLOYMENT.md) | Environment setup, PostgreSQL migrations, Docker Compose, backups, and TLS |
| [Security Policy](SECURITY.md) | Vulnerability disclosure, threat model, and operator hardening checklist |
| [Claims and Verification](CLAIMS.md) | Implemented controls, known limits, and regulatory disclaimers |
| [Roadmap](ROADMAP.md) | Current Beta `4.0.2` milestones and planned 2027 goals |
| [Changelog](CHANGELOG.md) | Release history and unreleased changes |
| [Validation Guide](docs/VALIDATION.md) | Local OWASP labs (Juice Shop, DVWA, WebGoat, crAPI) and authorized HackerOne workflow |
| [Examples and Profiles](examples/README.md) | Scope JSON files, profile payloads, Caddyfile, and demo scripts |
| [Contributing](CONTRIBUTING.md) | Development setup, DCO sign-off, quality gates, and key files |
| [Governance](GOVERNANCE.md) | Roles, decision principles, and release requirements |
| [Support](SUPPORT.md) | Community channels, supported runtime matrix, and issue template notes |
| [Acceptable Use Policy](ACCEPTABLE_USE.md) | Rules of engagement for authorized security testing |
| [Privacy and Terms](docs/legal/privacy.md) | Open-source [privacy notice](docs/legal/privacy.md) and [terms summary](docs/legal/terms.md) |

---

## License

Distributed under the **Apache License 2.0**. See [LICENSE](LICENSE), [NOTICE](NOTICE), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

> **Notice:** IshAstra is an authorized security assessment tool. Use it only under written authorization, in line with [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md) and applicable law.
