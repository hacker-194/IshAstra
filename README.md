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
        Scanners["⚡ Live Inspection Suite<br/>(HTTP/TLS · Git/Config · Crawler · OpenAPI · TCP)"]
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
| **Default-Deny Scope Gate** | Every assessment target is checked against explicit `include`/`exclude` patterns and `allowed_ports`. Unauthorized requests receive HTTP `403` and generate an immutable audit log entry (`scope_gate_denied`). |
| **SSRF Defense & IP Pinning** | `validateExternalUrl()` and `runSafeHeaderProbe()` restrict outbound requests to `http:`/`https:`, reject RFC 1918, loopback, link-local (`169.254.169.254`), CGNAT, and private IPv6 ranges, and connect using the validated DNS address via a pinned socket lookup (preventing TOCTOU DNS rebinding). |
| **Authentication & RBAC** | Server-side Firebase ID token verification; issued API keys stored as SHA-256 hashes (raw secret returned once); per-workspace RFC 6238 TOTP MFA with scrypt recovery codes; organization membership rank hierarchy enforced. |
| **Tamper-Evident Audit Ledger** | `audit_entries` link `prev_hash` → `chain_hash` using SHA-256 or HMAC-SHA256 (`ISHASTRA_AUDIT_HMAC_KEY`), verifiable via `GET /api/audit/verify` and exportable in NDJSON or CEF format. |
| **Signed Trust Artifacts** | Purpose-separated HMAC-SHA256 signatures for evidence bundles (`ISHASTRA_BUNDLE_SECRET`), Trust Passports & Roll-Call attestations (`ISHASTRA_PASSPORT_SECRET`), Safe-Harbor testing permits (`PERMIT.*` with database revocation list), and offline licenses (`ISHASTRA_LICENSE_SECRET`). |

---

## 🚀 Quick Start Guide

Requires **Node.js 22+** (or Node.js 20+).

```bash
# 1. Clone the repository
git clone https://github.com/hacker-194/IshAstra.git
cd IshAstra

# 2. Install dependencies
npm install

# 3. Initialize environment configuration
cp .env.example .env

# 4. Run syntax linting & test suite (all 26 test suites)
npm run lint
npm test

# 5. Start development server on port 3000
npm start
```

Open `http://localhost:3000` in your browser. *If PostgreSQL environment variables are omitted, IshAstra runs in secure single-user local preview mode with in-memory storage.*

---

## 📦 Production Deployment (PostgreSQL & Docker)

1. Configure production secrets (`ISHASTRA_API_KEY`, `ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_BUNDLE_SECRET`, `ISHASTRA_LICENSE_SECRET`, `ISHASTRA_PASSPORT_SECRET`) and PostgreSQL connection variables in `.env`.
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

See [DEPLOYMENT.md](DEPLOYMENT.md) for production hardening, backups (`pg_dump`), and TLS termination.

---

## 📚 Documentation Index

| Guide | Description |
|---|---|
| [Architecture](ARCHITECTURE.md) | Comprehensive component breakdown, data flow, and database schema |
| [Deployment Operations](DEPLOYMENT.md) | Environment setup, PostgreSQL migration, Docker Compose, and backups |
| [Security Policy](SECURITY.md) | Vulnerability disclosure, threat model, and operator hardening checklist |
| [Claims & Verification](CLAIMS.md) | Implemented controls, partial test coverage, and regulatory disclaimers |
| [Roadmap](ROADMAP.md) | Beta milestone status and planned Q1/Q2 2027 milestones |
| [Examples & Profiles](examples/README.md) | Scope JSON files, profile time budgets, and quickstart demo script |
| [Acceptable Use Policy](ACCEPTABLE_USE.md) | Mandatory rules of engagement for authorized security testing |

---

## 📄 License

Distributed under the **Apache License 2.0**. See [LICENSE](LICENSE), [NOTICE](NOTICE), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). 

> **Notice:** IshAstra is an authorized security assessment utility. Use strictly under written authorization in accordance with [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md) and applicable legal frameworks.
