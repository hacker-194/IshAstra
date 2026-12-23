<div align="center">

# IshAstra · इशअस्त्र
### Authorized Security Assessment, Tamper-Evident Audit Evidence & Supply-Chain Trust Platform

[![Node.js Version](https://img.shields.io/badge/node-%3E%3D22.0.0-brightgreen.svg)](https://nodejs.org/)
[![PostgreSQL](https://img.shields.io/badge/database-PostgreSQL%2015%2B-blue.svg)](https://www.postgresql.org/)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Status](https://img.shields.io/badge/status-Beta%204.0.2-orange.svg)](ROADMAP.md)

*Security work you can prove.*

</div>

---

## 🎯 Executive Summary

**IshAstra** is an authorization-first security assessment, tamper-evident audit evidence, and supply-chain Trust Passport platform engineered for regulated enterprises, financial institutions, and telecommunication operators in Nepal and Asia. 

Designed to eliminate security hand-waving and regulatory compliance friction, IshAstra enforces strict default-deny written scope gates before executing any check, records immutable hash-chained audit trails in PostgreSQL, maps findings directly against NTA, NRB, NCSP, and 7 regional Asian compliance frameworks, and issues cryptographically signed verification tokens for vendor readiness and safe-harbor testing.

---

## 🏗️ System Architecture

IshAstra employs a multi-tiered defense-in-depth architecture where every request is authenticated, strictly validated against a default-deny scope policy, and executed through pinned sockets to prevent SSRF and DNS-rebinding attacks before writing to an immutable ledger:

```mermaid
flowchart TD
    subgraph Tier1 ["1. Access & Ingestion Layer"]
        UI["🖥️ Web Console<br/>(Bilingual EN/नेपाली SPA)"]
        CI["🤖 CI/CD Automation<br/>(SARIF / CLI Ingestion)"]
    end

    subgraph Tier2 ["2. Edge Security & Zero-Trust Boundary"]
        SecHeaders["🛡️ Perimeter Guard<br/>(CSP, HSTS, X-Frame-Options, Rate Limiting)"]
        AuthMFA["🔑 Identity Verification<br/>(Firebase ID Token · SHA-256 API Key · TOTP MFA)"]
    end

    subgraph Tier3 ["3. Policy, Scope & SSRF Enforcement"]
        ScopeGate{"⚖️ Scope Gate<br/>(Default-Deny Policy)"}
        SSRF["🔒 SSRF Guard & IP Pinning<br/>(RFC 1918 / 169.254 Block · DNS Pre-Validation)"]
    end

    subgraph Tier4 ["4. Live Assessment & Compliance Crosswalks"]
        Scanners["⚡ Live Inspection Suite<br/>(10 Built-In Scope-Gated Checks + Optional External Binaries)"]
        Matrix["📋 Compliance Engine<br/>(NTA 2077 · NRB CRG 2023 · NCSP · Asian Frameworks)"]
    end

    subgraph Tier5 ["5. Cryptographic Ledger & Data Persistence"]
        DB[("💾 PostgreSQL 15+ / Drizzle ORM<br/>(Multi-Tenant Isolation · State Snapshots)")]
        AuditChain["⛓️ Hash-Chained Audit Ledger<br/>(prev_hash ➔ chain_hash Sealed Trail)"]
        Artifacts["📜 Cryptographic Token Engine<br/>(PASSPORT.* · PERMIT.* · ATTEST.*)"]
    end

    UI --> SecHeaders
    CI --> SecHeaders
    SecHeaders --> AuthMFA
    AuthMFA --> ScopeGate

    ScopeGate -->|"❌ Out-of-Scope (HTTP 403)"| AuditChain
    ScopeGate -->|"✅ Authorized Target"| SSRF

    SSRF --> Scanners
    Scanners --> Matrix

    Matrix --> DB
    Matrix --> AuditChain
    DB --> Artifacts
```

---

## 🔄 End-to-End Operational Workflow

The following sequence illustrates the strict 4-phase lifecycle of an assessment—from client invocation to cryptographic audit commitment:

```mermaid
sequenceDiagram
    autonumber
    actor Client as 👤 Operator / CI Pipeline
    participant Edge as 🛡️ API Gateway & Auth
    participant Scope as ⚖️ Scope Gate
    participant SSRF as 🔒 SSRF Guard (DNS Pin)
    participant Engine as ⚡ Assessment Engine
    participant Ledger as ⛓️ PostgreSQL & Audit Chain

    %% Phase 1: Ingestion & Auth
    Note over Client,Edge: Phase 1: Zero-Trust Ingestion & Auth
    Client->>Edge: POST /api/assess { target, profile }
    Edge->>Edge: Verify Firebase Bearer token / API Key hash & Rate Limits

    %% Phase 2: Scope Gate Authorization
    Note over Edge,Scope: Phase 2: Scope Gate Verification (Default-Deny)
    Edge->>Scope: checkScopeGate(target, tenant_scope)
    
    alt Target Out of Scope
        Scope-->>Edge: Rejected (Out-of-Scope / Excluded)
        Edge->>Ledger: appendAudit({ event: "scope_gate_denied", target })
        Edge-->>Client: 403 Forbidden (Audit Logged)
    else Target Authorized
        Scope-->>Edge: Approved (Matched Include Rule)
        Edge->>Ledger: appendAudit({ event: "assessment_started", target })
        
        %% Phase 3: Safe Network Execution
        Note over Edge,SSRF: Phase 3: SSRF-Guarded Execution
        Edge->>SSRF: resolvePublicTarget(target)
        SSRF->>SSRF: Resolve DNS & Verify (Block RFC 1918 / Loopback / Cloud Metadata)
        SSRF->>Engine: Connect via Pinned Socket IP (Zero DNS Rebinding Window)
        Engine-->>Edge: Raw Probe Results & Technology Banners
        
        %% Phase 4: Compliance & Ledger Persistence
        Note over Edge,Ledger: Phase 4: Synthesis, Compliance & Cryptographic Commitment
        Edge->>Edge: Map Findings to NTA Byelaw 2077 & NRB CRG 2023 Rules
        Edge->>Ledger: Store findings, upsert job & update cluster revision
        Edge->>Ledger: Compute chain_hash = HMAC(prev_hash, payload)
        Edge-->>Client: 201 Created (Full Report, Remediation SLAs & SARIF 2.1.0)
    end
```

---

## 🛡️ Security Boundaries & Design Guarantees

| Security Control | Implementation Details |
|---|---|
| **Default-Deny Scope Gate** | Every assessment target, passport probe, and adapter call is checked against explicit `include`/`exclude` patterns, `allowed_ports`, policy revocation, and `expires_at` (`lib/scope_gate.js`). Unauthorized requests receive HTTP `403` and emit an audited `scope_gate_denied` record. |
| **SSRF, Proxy & Runtime Network Guard** | `lib/ssrf_guard.js`, `lib/egress_proxy.js`, and `lib/network_guard.js` restrict destinations to `http:`/`https:`, block RFC 1918/loopback/link-local (`169.254.169.254`)/CGNAT/private IPv6, pin DNS IPs, enforce runtime `AsyncLocalStorage` / preload hooks (`net.connect`, `dns.lookup`, `fetch`), route external scanner HTTP traffic through a scoped egress proxy that blocks out-of-scope redirects (`403`), and pass `nmap -n`, `nuclei -dr`, and `sqlmap --ignore-redirects`. |
| **Fail-Closed Audit & Durable Queue** | `executeAssessmentCore` commits `assessment_started`/`assessment_queued` via `appendAuditStrict` *before* any outbound probe executes (`HTTP 503` on failure). Jobs (`async: true` or in-flight) survive restarts via PostgreSQL or `lib/job_queue.js` and re-validate scope expiry and policy revocation before resuming. |
| **Authentication & Tenant Isolation** | Server-side Firebase ID token verification; SHA-256 hashed API keys; per-workspace RFC 6238 TOTP MFA with `scrypt` recovery codes; workspace-isolated jobs, findings, audit reads, compliance counts, and retest credits. |
| **Signed Artifacts & Reports** | Purpose-separated HMAC-SHA256 canonical JSON signatures for evidence bundles (`POST /api/evidence/verify`), executive reports (`POST /api/reports/executive/verify`), Trust Passports, Roll-Call attestations, Safe-Harbor permits (`PERMIT.*` with revocation list), and offline licenses. |

---

## 🚀 Quick Start Guide

Requires **Node.js 22+** (or Node.js 20+).

```bash
# 1. Clone the repository
git clone https://github.com/hacker-194/IshAstra.git
cd IshAstra

# 2. Install dependencies
npm ci

# 3. Initialize environment configuration
cp .env.example .env

# 4. Run syntax linting & full test suite
npm run lint
npm test

# 5. Run the self-contained localhost pilot flow (approve scope -> scan -> block out-of-scope -> signed report verify)
npm run demo:pilot

# 6. Or start the server on port 3000 (also via ./bin/ishastra.mjs start)
npm start
```

Open `http://localhost:3000` in your browser. *If PostgreSQL environment variables are omitted, IshAstra persists runtime jobs locally in `.ishastra-jobs.json` (`ISHASTRA_JOB_QUEUE_FILE`) alongside in-memory workspace collections.*

### Regulatory Controls API

Clause-level mapping for NRB CRG 2023 and NTA Byelaw 2077, posture score, drift alerts, incident report drafts, and a read-only Auditor Portal:

- `GET /api/controls`, `GET /api/controls/status`, `GET /api/controls/:controlId` — control registry and per-workspace evaluation.
- `POST /api/controls/attest` — evaluate controls and return a signed control bundle (`ISHASTRA_BUNDLE_SECRET`).
- `POST /api/controls/crosswalk` — map evidence to controls across frameworks.
- `POST /api/controls/auditor/link`, `GET /api/controls/auditor/:token` — time-limited read-only auditor link (signed with `ISHASTRA_AUDIT_HMAC_KEY`).
- `POST /api/controls/auditor/verify` — verify a signed bundle without workspace access.
- `GET /api/controls/posture`, `GET /api/controls/drift` — posture score and change alerts.
- `POST /api/controls/incidents`, `GET /api/controls/incidents`, `GET /api/controls/incidents/:id/report` — incident records and NRB report drafts (HTML or JSON).

> **Compliance note:** Control texts and clause mappings are informational. A qualified compliance officer must confirm the clause wording and evidence rules. The system does not file reports to a regulator automatically.

---

## 📦 Production Deployment (PostgreSQL & Docker)

1. Configure production secrets (`ISHASTRA_API_KEY`, `ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_BUNDLE_SECRET`, `ISHASTRA_PASSPORT_SECRET`), a sign-in allowlist (`ISHASTRA_ALLOWED_EMAILS` or `ISHASTRA_ALLOWED_DOMAINS`), and PostgreSQL connection variables in `.env`.
2. Push Drizzle ORM schema:
   ```bash
   npx drizzle-kit push --config=src/db/drizzle.config.ts --force
   npm run preflight
   ```
3. Start the application via Docker Compose:
   ```bash
   docker compose -f examples/docker-compose.postgres.yml up -d --build
   curl -fsS http://localhost:3000/api/ready
   ```

See [DEPLOYMENT.md](DEPLOYMENT.md) for production hardening, PostgreSQL backup/restore scripts (`scripts/backup-db.sh`, `scripts/restore-db.sh`), and TLS termination (`examples/Caddyfile`).

---

## 📚 Documentation Index

| Guide | Description |
|---|---|
| [Architecture](ARCHITECTURE.md) | Component breakdown, data flow, DB locking, and schema |
| [Deployment Operations](DEPLOYMENT.md) | Environment setup, PostgreSQL migrations, Docker Compose, backups, and TLS |
| [Security Policy](SECURITY.md) | Vulnerability disclosure, threat model, and operator hardening checklist |
| [Claims & Verification](CLAIMS.md) | Implemented controls, honest boundaries, and regulatory disclaimers |
| [Roadmap](ROADMAP.md) | Current Beta `4.0.2` milestones and planned 2027 goals |
| [Changelog](CHANGELOG.md) | Release history and unreleased changes |
| [Examples & Profiles](examples/README.md) | Scope JSON files, profile payloads, Caddyfile, and demo scripts |
| [Contributing](CONTRIBUTING.md) | Development setup, DCO sign-off, quality gates, and key files |
| [Governance](GOVERNANCE.md) | Roles, decision principles, and release requirements |
| [Support](SUPPORT.md) | Community channels, supported runtime matrix, and issue template notes |
| [Acceptable Use Policy](ACCEPTABLE_USE.md) | Mandatory rules of engagement for authorized security testing |
| [Privacy & Terms](docs/legal/privacy.md) | Open-source [privacy notice](docs/legal/privacy.md) and [terms summary](docs/legal/terms.md) |

---

## 📄 License

Distributed under the **Apache License 2.0**. See [LICENSE](LICENSE), [NOTICE](NOTICE), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). 

> **Notice:** IshAstra is an authorized security assessment utility. Use strictly under written authorization in accordance with [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md) and applicable legal frameworks.
