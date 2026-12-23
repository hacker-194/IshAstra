# Claims and Verification Status

**Version:** 4.0.2 · **Last updated:** 2026-12-23

This document explicitly states **what IshAstra proves** and **what it does not prove**. It is written for bank CISOs, auditors, regulators, and partners evaluating IshAstra for Nepal and Asian markets.

---

## What IshAstra Proves vs. Does Not Prove

| IshAstra Proves (Technical Evidence) | IshAstra Does NOT Prove (Requires External Action) |
|---|---|
| Written authorization scope was checked (default-deny) before assessment execution | That your organization holds legal regulatory clearance without reviewing the signed scope letter |
| Tamper-evident hash-chained audit trail (`prev_hash` → `chain_hash`), persisted in PostgreSQL when configured | That no compromise occurred outside the monitored system or prior to deployment |
| SHA-256 pinned, HMAC-signed evidence bundle integrity via offline verifier | Formal regulator acceptance by NRB, NTA, NCSC, MAS, BNM, OJK, BSP, BOT, RBI, CERT-In, or MPS |
| Control crosswalk mappings to NTA Byelaw 2077 (clauses 53–56), NRB CRG 2023 (§§141, 145–147, 155–156, 159), NCSP 2023, and 7 regional Asian frameworks | Third-party certification (SOC 2 Type II, ISO/IEC 27001, PCI DSS) — **none issued yet** |
| Per-workspace RFC 6238 TOTP MFA, Firebase Google Sign-In ID-token verification, hashed recovery codes, and API keys stored only as SHA-256 hashes | Complete replacement of an independent human penetration tester or statutory IS auditor |
| Human validation / PTaaS review queue with reviewer sign-off & retest tracking | Local provider licensing (e.g., Singapore CSRO, Malaysia NACSA, India CERT-In empanelment, Vietnam Decree 332/2026) |

---

## Status Legend

- **IMPLEMENTED (Runtime)**: Working in the active Node.js 22+ / Express 5 deployment (PostgreSQL or in-memory mode) with automated self-checks.
- **PARTIAL**: Implemented with documented sandbox or integration boundaries (e.g., optional external CLI scanners).
- **ROADMAP / UNVERIFIED**: Planned milestone; not yet audited or certified externally.

---

## Current Capabilities & Verification Status

### 1. Authorization & Scope Gate
| Claim | Status | Notes |
|---|---|---|
| Default-deny Scope Gate matching hostname, wildcards, exclusions, `allowed_ports`, `expires_at`, strict policy narrowing, and server-generated policy IDs | IMPLEMENTED (Runtime) | No implicit default scope file is loaded when `ISHASTRA_SCOPE_FILE` is unset. Policies can only narrow the workspace scope; caller-supplied `policy_id` is rejected (`400`). Exposed in `GET /api/scope`, `POST /api/scope`, `POST /api/scope/check`, `POST /api/passports/:id/probe` (`403`), and restart queue recovery. |
| Scope-gated assessment creation returning HTTP `403` on out-of-scope targets & fail-closed `503` on audit failure | IMPLEMENTED (Runtime) | Audit commit (`assessment_started`/`assessment_queued`) runs before any outbound connection; denials emit `scope_gate_denied`. |
| Runtime network guard, scoped egress proxy, and external scanner containment | PARTIAL | Built-in live checks (HTTP headers, crawl, git exposure, OpenAPI, authz differential, SSRF/redirect surface, dynamic validation, mobile deep-link well-known files, cloud/runtime config exposure, TCP banner) run DNS-pinned under Node runtime socket/DNS/`fetch` hooks (`lib/network_guard.js`). `nuclei`, `nikto`, and `sqlmap` are wired to `lib/egress_proxy.js`, and `nmap` uses `-n` against the validated IP. External binaries are disabled by default and require `ISHASTRA_EXTERNAL_SCANNERS=1` (`true`/`on`/`yes`). Because `nmap`/`nuclei`/`nikto`/`sqlmap` and `docker` are absent in this sandbox, upstream binaries were tested via local proxy + preload child subprocess + `runBinary` harnesses; OS-level containment of arbitrary native sockets requires Linux network namespaces or `scripts/egress-firewall.sh` (`CAP_NET_ADMIN`). OOB SSRF callbacks, APK/IPA binary manifest parsing, and AWS/Azure/GCP IAM API audits still require external tooling/credentials. |

### 2. Persistence, Identity & Multi-User Access
| Claim | Status | Notes |
|---|---|---|
| Persistent PostgreSQL / Cloud SQL database storage via Drizzle ORM | IMPLEMENTED (Runtime) | Tables `users`, `workspace_state`, `workspace_records`, `audit_entries`, and `revoked_permit_ids` defined in `src/db/schema.ts`. Falls back cleanly to in-memory storage when `SQL_*` vars are unset. |
| Firebase Google Sign-In & Bearer API key enforcement | IMPLEMENTED (Runtime) | `src/lib/firebase-admin.ts` verifies ID tokens server-side and rejects unverified emails. Production refuses to start unless `ISHASTRA_ALLOWED_EMAILS` or `ISHASTRA_ALLOWED_DOMAINS` is set. Issued API keys are stored as SHA-256 hashes (raw secret shown once at creation; legacy plaintext keys migrate on first use) and default to least-privilege `operator` role. Admin workspace access requires `ISHASTRA_ADMIN_EMAILS` or a workspace `owner_email` match. |
| Tenant isolation, RBAC & admin-only platform routes | IMPLEMENTED (Runtime) | Jobs, findings, assets, policies, scopes, passports, permits, evidence, PTaaS reviews, orgs, API keys, and audit reads are scoped to the caller's workspace (or workspace membership). Scope/permit changes require `approver`+, policy mutations require `POLICY_WRITE`, and platform settings, tenants, integrations, and workspace reset require an admin workspace. Org memberships enforce minimum roles (`team_lead` / `org_admin`) and `canAssignRole`. |
| Workspace target quotas | IMPLEMENTED (Runtime) | Each workspace has a tier (`free`, `standard`, `pro`, `enterprise`, `unlimited`) mapped in `lib/permissions.js` (`getEntitlementsForTier`); assessment creation enforces `max_targets` per tier and returns HTTP `402` at the limit. Seat and tenant-count limits are not enforced automatically. |
| Multi-replica locking & HA database clustering | PARTIAL | PostgreSQL transactional audit locking (`pg_advisory_xact_lock`), atomic queued-job claiming (`tryClaimQueuedJob`), and scheduler advisory locking (`pg_try_advisory_lock`) are implemented. Multi-region active/active PostgreSQL HA clustering remains unverified. |

### 3. Compliance Mapping Accuracy (Nepal & Asia)
| Claim | Status | Notes |
|---|---|---|
| NTA Cyber Security Byelaw, **2077 (2020)** — Clauses 31, 49, 53 (6-mo audit report), 54 (quarterly PT/VA), 55 (annual IS audit by NTA/GoN-designated auditor), 56 | IMPLEMENTED (Runtime) | Verified automatically by `GET /api/compliance/verify`. Replaces outdated "2078 / Sec 4.x" references. |
| NRB Cyber Resilience Guidelines **2023 (CRG 2023)** — §§141, 145, 146–147, 155–156, 159 (incl. mobile apps & SDLC) + legacy 7/074, 8/075, 11/076 | IMPLEMENTED (Runtime) | Informational control mapping; auditor sign-off still required. |
| NCSP 2023 (2080 BS) mapping | IMPLEMENTED (Runtime) | Informational alignment. |
| Asia frameworks: MAS TRM §13.2.4, BNM RMiT, OJK POJK 11/2022 & SEOJK 29/2022, BSP M-2024-029, BOT SorKorChor 5/2566, India RBI/CERT-In/SEBI CSCRF/DPDP 2025, Vietnam Law 116/2025 & Decree 332/2026 | IMPLEMENTED (Runtime) | Includes jurisdiction-specific local provider licensing & data-residency notes. |
| Brand cleanliness (zero legacy "Strix" / "स्ट्रिक्स" references) | IMPLEMENTED (Runtime) | Checked automatically by `GET /api/compliance/verify`. Nepali output uses **इशअस्त्र (IshAstra)**. |

### 4. Security, MFA & Evidence Integrity
| Claim | Status | Notes |
|---|---|---|
| Per-workspace RFC 6238 TOTP MFA & `scrypt`-hashed recovery codes | IMPLEMENTED (Runtime) | Pure Node.js `crypto`, ±1 time-step drift window, timing-safe verification; MFA state is stored per workspace (`mfa_states`), with the legacy single `mfa_state` hydrated only for the admin workspace. |
| Tamper-evident hash-chained audit trail & fail-closed gate | IMPLEMENTED (Runtime) | Canonical-JSON SHA-256 or HMAC-SHA256 (`ISHASTRA_AUDIT_HMAC_KEY`), persisted in `audit_entries`; PostgreSQL verifies the full chain from genesis via keyset pagination, while in-memory mode uses signed checkpoints past 5,000 events. Assessments abort HTTP `503` before outbound traffic if strict audit persistence fails. |
| Signed evidence bundles & signed executive reports (`POST /api/reports/executive/verify`) | IMPLEMENTED (Runtime) | Both `POST /api/evidence/verify` and `POST /api/reports/executive/verify` compute canonical-JSON HMAC-SHA256 signatures and detect any field modification. |
| Clause-level NRB CRG 2023 / NTA Byelaw 2077 control attestation, signed control bundles, and read-only Auditor Portal | IMPLEMENTED (Runtime) | Endpoints: `GET /api/controls`, `GET /api/controls/status`, `GET /api/controls/:controlId`, `POST /api/controls/attest`, `POST /api/controls/crosswalk`, and `POST /api/controls/auditor/link` / `POST /api/controls/auditor/verify`. Bundle signing uses `ISHASTRA_BUNDLE_SECRET`; auditor links use `ISHASTRA_AUDIT_HMAC_KEY` and expire. Mapping is informational and needs compliance-officer review. |
| Regulatory posture score, drift alerts, and NRB incident report drafts | IMPLEMENTED (Runtime) | Endpoints: `GET /api/posture`, `GET /api/drift`, `POST /api/incidents`, `GET /api/incidents`, `GET /api/incidents/:id`, `GET /api/incidents/:id/report`. Scores and HTML/JSON report drafts are informational. Filing with the regulator stays manual. |
| Restart-surviving job queue & live cancellation | IMPLEMENTED (Runtime) | `async: true` (`HTTP 202`) and in-flight jobs persist via PostgreSQL or `ISHASTRA_JOB_QUEUE_FILE` (`lib/job_queue.js`), re-validate policy revocation and `expires_at` on startup, and abort live probes on `POST /api/assess/:jobId/cancel`. |
| SSRF guard on webhooks & header probes | IMPLEMENTED (Runtime) | Allows only `http:`/`https:`, resolves DNS to reject private/loopback/metadata IPs (`169.254.169.254`), enforces `ISHASTRA_WEBHOOK_ALLOWLIST`, pins socket IP lookup, and blocks redirects. Integration secrets are masked on read. |
| Real-world anti-bot challenge handling | IMPLEMENTED (Runtime) | Header probes detect Vercel, Cloudflare, and AWS WAF challenge responses, return `challenge_blocked`, skip remaining adapters for the job, and never score challenge-page headers as site findings. UI and verdicts label the block clearly. |
| Security headers, sanitized `X-Request-ID`, `Cache-Control: no-store` on APIs, and stack-free JSON errors | IMPLEMENTED (Runtime) | Includes `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Referrer-Policy`, `X-Content-Type-Options: nosniff`, and graceful `SIGTERM`/`SIGINT` shutdown. |

### 5. Trust Network & Safe-Harbor Permits
| Claim | Status | Notes |
|---|---|---|
| Trust Passport issuance, due-care scoring (0–100), HMAC-signed `PASSPORT.*` token verification & privacy-safe public card | IMPLEMENTED (Runtime) | Score is computed from **self-reported** control signals (`attestation_basis: self_reported_controls`); IshAstra signs the attestation but does not independently verify those controls. Public card (`/api/public/passport/:id`) omits internal `owner_note`; sample entries are clearly tagged as **Sample**. |
| Safe-Harbor Digital Testing Permits (`PERMIT.*`) with instant kill-switch revocation | IMPLEMENTED (Runtime) | Time-boxed HMAC-signed authorization tokens; revocations persist in `revoked_permit_ids` and immediately fail `/api/permits/verify`. |
| Automated compliance registry & brand verifier (`20/20` checks) | IMPLEMENTED (Runtime) | Verified via `GET /api/compliance/verify`. This is a self-test that the citation registry matches expected clauses and branding rules; it is **not** a legal audit or regulator validation. |

### 6. Delivery & Certifications
| Claim | Status | Notes |
|---|---|---|
| Human Validation / PTaaS review queue, retest credits & reviewer attestation | IMPLEMENTED (Runtime) | Supports independent tester sign-off and attestation hash chaining. |
| Third-party penetration test of IshAstra | ROADMAP / UNVERIFIED | Budgeted prior to enterprise BFI GA. |
| SOC 2 Type II / ISO 27001 / PCI DSS certification | ROADMAP / UNVERIFIED | Informational crosswalks only; no certificate issued yet. |