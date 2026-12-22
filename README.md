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

The following diagram illustrates the complete request lifecycle, security enforcement layers, and PostgreSQL / in-memory persistence boundary:

```mermaid
graph TD
    subgraph Client ["Client Layer"]
        Browser["Browser SPA (Bilingual EN/नेपाली)"]
        CLI["CLI / Automated CI/CD"]
    end

    subgraph Edge ["Express 5 Edge & Security Middleware (:3000)"]
        Headers["Security Headers (CSP, HSTS, X-Frame-Options)"]
        RateLimit["Sliding-Window Rate Limiter"]
        Auth["Auth Middleware (Firebase ID Token / SHA-256 API Key)"]
        MFA["Optional TOTP MFA (X-MFA-Code)"]
    end

    subgraph Core ["Domain Logic & Scope Enforcement"]
        ScopeGate["Default-Deny Scope Gate (checkScopeGate)"]
        SSRF["SSRF Guard (DNS Resolution & IP Pinning)"]
        Scanner["Built-in Scanners & Adapters (HTTP, Git, Crawl, OpenAPI, TCP)"]
        Compliance["Compliance Engine (NTA, NRB, NCSP crosswalks)"]
    end

    subgraph Storage ["Persistence & Audit Layer"]
        DB[(PostgreSQL 15+ / Drizzle ORM)]
        AuditChain["Tamper-Evident Hash-Chained Audit Trail"]
        Revocation["Revoked Permits Registry"]
    end

    Browser --> Headers
    CLI --> Headers
    Headers --> RateLimit
    RateLimit --> Auth
    Auth --> MFA
    MFA --> ScopeGate
    ScopeGate -->|Unauthorized → 403 & Audit Denied| Browser
    ScopeGate -->|Authorized| SSRF
    SSRF --> Scanner
    Scanner --> Compliance
    Compliance --> DB
    Scanner --> AuditChain
    ScopeGate --> AuditChain
    DB --> AuditChain
    AuditChain --> Revocation
```

---

## 🔄 End-to-End Operational Workflow

```mermaid
sequenceDiagram
    autonumber
    actor Operator as Security Operator
    participant API as Express 5 API
    participant Gate as Scope Gate
    participant SSRF as SSRF Guard & DNS Pinned Fetch
    participant Audit as Hash-Chained Audit Ledger
    participant DB as PostgreSQL Store

    Operator->>API: POST /api/assess { target, profile }
    API->>Gate: checkScopeGate(target, workspace_scope)
    alt Target Out of Scope
        Gate-->>API: { allowed: false, reason: "Default-deny violation" }
        API->>Audit: appendAudit({ event: "scope_gate_denied", target })
        API-->>Operator: HTTP 403 Forbidden
    else Target Authorized
        Gate-->>API: { allowed: true, matched_include }
        API->>Audit: appendAudit({ event: "assessment_started", target })
        API->>SSRF: Resolve IP, block private/metadata ranges, connect via pinned IP
        SSRF-->>API: HTTP response headers & body summary
        API->>API: Synthesize findings, calculate SLAs & SARIF report
        API->>DB: Upsert job, findings, and update cluster revision
        API->>Audit: appendAudit({ event: "assessment_completed", findings_count })
        API-->>Operator: HTTP 201 Created (Assessment Result & SARIF)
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
