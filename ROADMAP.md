# Roadmap

IshAstra is a security assessment, audit evidence, and supply-chain readiness platform for regulated markets in Nepal and Asia.

**Current status:** Beta `4.0.2` — ready for supervised pilots and single-host PostgreSQL / Cloud SQL deployments. Not externally audited or certified yet; see [CLAIMS.md](CLAIMS.md).

---

## Milestones

| Milestone | Target | Status | Summary |
|---|---|---|---|
| **Node.js 22 / Express 5 Platform Core** | 2026-12-21 | **Done** | Bilingual EN/नेपाली (`इशअस्त्र`) SPA, default-deny Scope Gate, RFC 6238 TOTP MFA, hash-chained audit trail, signed evidence packs & executive reports. |
| **Nepal & Asia Compliance Engine (`20/20`)** | 2026-12-21 | **Done** | Source-aligned NTA Byelaw 2077 (clauses 31, 49, 53–56), NRB CRG 2023 (§§141, 145–147, 155–156, 159), NCSP 2023, and 7 regional Asian frameworks with Bikram Sambat dates and automated self-verifier. |
| **Trust Passport & Safe-Harbor Permits** | 2026-12-21 | **Done** | Signed `PASSPORT.*` vendor readiness cards, SSRF-guarded header probes, and `PERMIT.*` kill-switch testing permits. |
| **Cloud SQL PostgreSQL & Firebase Google Sign-In** | 2026-12-21 | **Done** | Drizzle ORM persistence (`users`, `workspace_state`, `workspace_records`, `audit_entries`, `revoked_permit_ids`), preflight check (`5/5` tables), advisory locks, verified-email enforcement, and zero-storage Google Sign-In authentication. |
| **Outbound Egress Containment & 10 Live Built-In Checks** | 2026-12-22 | **Done** | DNS-pinned SSRF guard, scoped egress proxy, runtime preload hooks, safe live checks across all 10 built-in adapters, fail-closed audit gate, and restart-surviving durable job queue. |
| **CI/CD, Release & Ops Templates** | 2026-12-22 | **Done** | Hardened `security-gate.yml`, Node.js 22 CI smoke suite, CodeQL, Hadolint, TruffleHog, Trivy, `scripts/backup-db.sh`, `scripts/restore-db.sh`, `examples/Caddyfile`, CLI (`bin/ishastra.mjs`), and `npm run demo:pilot`. |
| **Unit, Security & HTTP Integration Suite (`node:test`)** | 2026-12-22 | **Done** | Automated tests covering Scope Gate, strict policy narrowing, server-generated policy IDs, least-privilege API key roles, signed audit checkpoints, network containment, queue restart & cancellation, tenant isolation, MFA, SIEM export, live adapters, and CI/ops checks. |
| **Regulatory Controls & Auditor Portal** | 2026-12-23 | **Done** | Clause-level NRB CRG 2023 and NTA Byelaw 2077 control attestation with signed bundles, read-only time-limited Auditor Portal, posture score and drift alerts, NRB incident report drafts, and evidence reuse crosswalk. Mapping is informational and needs compliance-officer review. |
| **Independent Security Audit & Penetration Test** | 2027-04-30 | **Planned** | Third-party assessment covering Scope Gate, SSRF protections, multi-tenant isolation, and evidence signing before BFI GA. |
| **Distributed Worker Pool & Active/Active HA** | 2027-06-30 | **Planned** | Dedicated sandboxed scanner worker processes (`nmap`, `nuclei`, `nikto`, `sqlmap`) isolated with Linux network namespaces and multi-region PostgreSQL HA validation. |

---

## Contributing to the Roadmap

Open a [GitHub Discussion](https://github.com/hacker-194/IshAstra/discussions) or [Issue](https://github.com/hacker-194/IshAstra/issues) with reproducible requirements, regulatory references, or verified test cases.
