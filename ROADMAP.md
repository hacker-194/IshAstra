# Roadmap

IshAstra is an authorization-first security assessment, audit-evidence, and supply-chain readiness platform tailored for Nepal and Asian regulated markets.

**Current status:** Beta `4.0.2` — ready for supervised pilots and single-host PostgreSQL / Cloud SQL deployments. Not externally audited or certified yet; see [CLAIMS.md](CLAIMS.md).

---

## Milestones

| Milestone | Target | Status | Summary |
|---|---|---|---|
| **Node.js 22 / Express 5 Platform Core** | 2026-12-21 | **Done** | Bilingual EN/नेपाली (`इशअस्त्र`) SPA, default-deny Scope Gate, RFC 6238 TOTP MFA, hash-chained audit trail, signed evidence packs. |
| **Nepal & Asia Compliance Engine (`20/20`)** | 2026-12-21 | **Done** | Source-aligned NTA Byelaw 2077 (clauses 31, 49, 53–56), NRB CRG 2023 (§§141, 145–147, 155–156, 159), NCSP 2023, and 7 regional Asian frameworks with Bikram Sambat dates and automated self-verifier. |
| **Trust Passport, 6h Roll-Call & Safe-Harbor Permits** | 2026-12-21 | **Done** | Signed `PASSPORT.*` vendor readiness cards, SSRF-guarded header probes, `ATTEST.*` emergency CVE roll-call + regulator dossiers, and `PERMIT.*` kill-switch testing permits. |
| **Cloud SQL PostgreSQL & Firebase Google Sign-In** | 2026-12-21 | **Done** | Drizzle ORM persistence (`users`, `workspace_state`, `workspace_records`, `audit_entries`, `revoked_permit_ids`), Cloud SQL `asia-south1` compatibility, and zero-storage Google Sign-In authentication. |
| **CI/CD, Release & Container Hardening** | 2026-12-21 | **Done** | Node.js 22 CI smoke suite, tag-triggered GitHub Releases (`release.yml`), CodeQL JS/TS analysis, Hadolint, Docker Compose validation, TruffleHog secret scanning, and Trivy container checks. |
| **Unit & HTTP Integration Suite (`node:test`)** | 2026-12-21 | **Done** | `tests/*.test.js` covers Scope Gate normalization/exclusions, adapters & SARIF/CI gates, RBAC rank escalation, MFA recovery codes, offline licensing, SIEM formatting, SSRF, and live HTTP API enforcement. |
| **SIEM Audit Export & Runnable Examples** | 2026-12-21 | **Done** | `GET /api/audit/export` (NDJSON & CEF) plus Audit Log UI exporter, annotated scopes/profiles, two-service PostgreSQL Compose file, and `npm run demo`. |
| **Live Payment Gateway Webhooks (Nepal / Asia)** | 2027-02-28 | **Planned** | Optional merchant webhook adapters for eSewa, Khalti, ConnectIPS, and card checkout verification. |
| **Independent Security Audit & Penetration Test** | 2027-04-30 | **Planned** | Third-party assessment covering Scope Gate, SSRF protections, multi-tenant isolation, and evidence signing before BFI GA. |
| **Multi-Instance Session & Worker Queue Scaling** | 2027-06-30 | **Planned** | Distributed worker execution and external sandboxed scanner runners (`nmap`, `nuclei`) isolated from the API process. |

---

## Contributing to the Roadmap

Open a [GitHub Discussion](https://github.com/hacker-194/IshAstra/discussions) or [Issue](https://github.com/hacker-194/IshAstra/issues) with reproducible requirements, regulatory references, or verified test cases.
