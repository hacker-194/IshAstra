# IshAstra Market Research & Go-to-Market Strategy: Nepal & Asia

**Target:** Nepal & Asian regulated markets (Banking, Telecom, Government)
**Product:** IshAstra v4.0.2 — Authorization-first security assessment platform
**Date:** December 2026 | **Status:** Beta, open source (Apache-2.0)

---

## Table of Contents

1. [Executive Summary](#exec)
2. [Market Landscape — Nepal & Asia](#market)
3. [TAM / SAM / SOM Analysis](#tam)
4. [Competitive Landscape](#competitive)
5. [IshAstra's Defensible Advantages](#moats)
6. [Buyer Personas & Objection Handling](#buyer)
7. [Go-to-Market Strategy](#gtm)
8. [Pricing & Packaging](#pricing)
9. [Product Roadmap](#roadmap)
10. [Risks & Mitigations](#risks)
11. [Success Metrics (KPIs)](#kpis)

---

## 1. Executive Summary {#exec}

### The Core Thesis

IshAstra is the only security assessment platform architected from the ground up for regulated environments that require proof of authorization before every network connection.

In Nepal, the convergence of three regulatory frameworks — NRB Directives (banking), NTA Byelaw 2078 (telecom), and NCSP 2080 (national cybersecurity) — creates a mandatory, recurring demand for authorized penetration testing and vulnerability assessment. Existing tools (Nessus, Burp, Nuclei, Metasploit) cannot satisfy the "prove you were authorized" requirement. IshAstra does — via TLA+ verified default-deny scope gate, Ed25519-signed evidence bundles, and automated compliance mapping.

### Key Metrics at a Glance

| Metric | Value |
|--------|-------|
| Nepal TAM (Quarterly) | ~$10M |
| Regulated Entities | 160+ |
| Direct Competitors with Authorization-First Architecture | 0 |
| TLA+ Verified Invariants | 6 |

### Key Findings

- **Regulatory tailwind:** NRB Directive 11/076 mandates quarterly VAPT for all Class A/B/C banks (~40 entities). NTA Byelaw 2078 requires annual audits for 25+ telcos/ISPs. NCSP 2080 extends to critical infrastructure across sectors.
- **No viable alternative:** Current workflow = manual scope docs → email approvals → run scanners → manual SARIF → PDF reports → auditor asks "prove this IP was authorized." IshAstra automates the entire chain with cryptographic proof.
- **First-mover window:** 12-18 months before global vendors (Tenable, Rapid7, PortSwigger) add equivalent authorization-gate features — if they ever do (architectural mismatch).
- **Open source as distribution:** Apache-2.0 + self-hosted = zero procurement friction for security teams. Pilots convert to production via operational dependency, not license sales.

---

## 2. Market Landscape — Nepal & Asia {#market}

### 2.1 Nepal Regulatory Framework (The Demand Driver)

#### NRB (Nepal Rastra Bank) Directives — Banking Sector

| Directive | Scope | Key Controls | Frequency | Affected Entities |
|-----------|-------|--------------|-----------|-------------------|
| 7/074 | IT Security Policy | 4.2 Credential mgmt, 5.1 Access control | Annual review | All BFIs |
| 8/075 | Information Security | 6.1 Asset mgmt, 6.3 Info leakage, 7.1 Secure config | Annual | All BFIs |
| 11/076 | Cyber Security | 5.1 Vuln mgmt, 5.2 Pen testing, 6.1 Incident response | **Quarterly VAPT** | Class A/B/C Banks (~40) |
| 19/078 | Digital Banking | API security, 3rd party risk | Annual | Digital banks |

**48 mapped controls** in IshAstra's compliance engine. Quarterly VAPT = 160 assessments/year minimum for banking alone.

#### NTA (Nepal Telecommunications Authority) Byelaw 2078 — Telecom Sector

| Section | Requirement | IshAstra Mapping |
|---------|-------------|------------------|
| §9 | Authentication & Access Control | Scope gate Layer 1/2/3 + capability tokens |
| §11 | Network Security Monitoring | Egress gateway + continuous monitoring |
| §12 | Configuration Management | Template allowlist (Nuclei misconfig checks) |
| §15 | Patch & Vulnerability Management | CVE-2024-* template coverage |
| SS7/Diameter/GTP/5G | Telecom-specific protocol security | 4 dedicated controls in mapping |

**7 core + 4 telecom-specific controls**. 25+ licensed telcos/ISPs requiring annual assessment.

#### NCSP 2080 (National Cyber Security Policy) — Cross-Sector

| Domain | Controls | Sectors Covered |
|--------|----------|-----------------|
| A.8 Asset Management | A.8.1.1 Inventory | All critical infrastructure |
| A.9 Access Control | A.9.2.3 Privileged access | Gov, Energy, Finance, Health |
| A.12 Operations Security | A.12.1.2 Change mgmt, A.12.6.1 Vuln mgmt | All |
| A.13 Communications | A.13.1.1 Network controls | Telecom, Banking, Gov |

**10 core + 4 sector-specific controls**. Mandates "authorized assessment" — the exact phrasing IshAstra solves.

### 2.2 Asia-Pacific Regulatory Convergence

| Country | Key Regulations | Regulated Entities |
|---------|-----------------|-------------------|
| **India** | RBI Master Direction (2024), CERT-In Directions, DPDP Act 2023 | 1500+ |
| **Bangladesh** | Bangladesh Bank ICT Security Guidelines, BTRC Cyber Security Guidelines | 60+ banks, 4 telcos |
| **Sri Lanka** | CBSL Direction No. 2/2024, TRCSL telecom security framework | 25+ banks |
| **Philippines** | BSP Circular 1140, NPC privacy impact assessments | 50+ banks |
| **Vietnam** | Decree 53/2022/ND-CP, SBV banking IT security | 40+ banks |
| **Indonesia** | OJK Regulation 11/POJK.03/2023, BSSN national cyber agency mandates | 100+ banks |

### 2.3 Market Structure

| Segment | Buyers | Current Spend (Annual) | Pain Points |
|---------|--------|------------------------|-------------|
| Class A Banks (Nepal) | CISO, Head of InfoSec, Audit Committee | ₨15-40L per VAPT cycle | Manual scope management, no audit trail, consultant dependency |
| Class B/C Banks | IT Manager, Compliance Officer | ₨8-20L per VAPT cycle | Budget constraints, lack of in-house expertise |
| Telcos/ISPs | CTO, NOC Lead, Regulatory Affairs | ₨25-60L annual | SS7/Diameter scope complexity, 5G attack surface |
| Gov/Critical Infra | NITC, Ministry IT, Sector CISOs | ₨50L-2Cr project-based | Multi-vendor coordination, evidence chain gaps |
| Consultancies/MSSPs | Practice Leads, Delivery Managers | Tooling budget ₨5-15L | Differentiation, client proof delivery, staff efficiency |

---

## 3. TAM / SAM / SOM Analysis {#tam}

### Nepal (Beachhead Market)

| Metric | Calculation | Value |
|--------|-------------|-------|
| TAM (Total Addressable Market) | 160 entities × ₨25L avg annual spend | **₨400Cr (~$30M)** |
| SAM (Serviceable Available Market) | Entities with in-house security teams (40%) × ₨25L | **₨160Cr (~$12M)** |
| SOM (Serviceable Obtainable Market — Year 3) | 15% SAM penetration via pilots + MSSP channel | **₨24Cr (~$1.8M ARR)** |

### South Asia Expansion (Year 2-3)

| Country | Regulated Entities | Est. Annual Spend/Entity | SAM |
|---------|-------------------|-------------------------|-----|
| India | 1,500+ | ₹50L | ₹7,500Cr (~$900M) |
| Bangladesh | 65 | ৳40L | ৳2,600Cr (~$22M) |
| Sri Lanka | 25 | LKR 15M | LKR 375Cr (~$1.1M) |
| Philippines | 50 | ₱3M | ₱150M (~$2.6M) |
| Vietnam | 40 | ₫1.2B | ₫48B (~$1.9M) |
| Indonesia | 100 | Rp1.5B | Rp150B (~$9.4M) |

**Combined South Asia SAM: ~$940M**. IshAstra's architecture (multi-tenant, localization-ready, compliance-mapped) is uniquely positioned for this regional play.

### Bottom-Up Validation (Nepal)

- Class A banks (15): 4 quarterly VAPTs × ₨30L = ₨1.8Cr/yr each → ₨27Cr total
- Class B/C banks (25): 4 quarterly VAPTs × ₨15L = ₨6Cr/yr each → ₨15Cr total
- Telcos (8): Annual ₨40L = ₨3.2Cr total
- Gov/Critical infra (12): Project-based ₨1Cr avg = ₨12Cr total
- MSSPs/Consultancies (20): Tooling ₨10L = ₨2Cr total

**Total realistic annual budget: ~₨59Cr ($4.4M)** — aligns with SAM estimate

---

## 4. Competitive Landscape {#competitive}

### 4.1 Direct Competitors (VAPT Platforms)

| Vendor | Type | Strengths | Gaps vs IshAstra | Nepal Presence |
|--------|------|-----------|------------------|----------------|
| Tenable.io / Nessus | Commercial SaaS/On-prem | Massive plugin DB, brand trust, compliance templates | No authorization gate, no evidence signing, no scope pinning, high cost | Resellers only |
| Rapid7 InsightVM | Commercial SaaS | Good remediation tracking, cloud-native | No default-deny architecture, no TLA+ proof, US data residency | Limited |
| Qualys VMDR | Commercial SaaS | Scannerless, continuous | No scope enforcement, no signed evidence, cloud-only | Resellers |
| PortSwigger Burp Suite Enterprise | Commercial On-prem/SaaS | Best-in-class web scanning, CI/CD integration | No network-layer scope gate, no multi-tenant isolation, no compliance mapping | Direct |
| Cobalt.io / HackerOne | PtaaS (Platform) | Crowdsourced talent, managed programs | Not a tool — service model, no self-hosted, no authorization proof | Remote only |

### 4.2 Open Source / Community Tools (The Real Daily Competition)

| Tool | Use Case | Why Buyers Use It | Why It Fails in Regulated Context |
|------|----------|-------------------|-----------------------------------|
| Nuclei | Template-based scanning | Free, fast, 10k+ templates, extensible | No scope enforcement, interactsh callbacks violate egress policy, no evidence chain |
| Nmap | Port/service discovery | Industry standard, NSE scripts | No authorization proof, scans drift out of scope, no compliance mapping |
| OWASP ZAP | Web app scanning | Free, active scan, CI/CD | No scope gate, no multi-tenancy, no audit trail |
| Metasploit | Exploitation framework | Comprehensive exploit DB | Destructive by default, opposite of "authorized read-only" |
| OpenVAS / Greenbone | Vulnerability management | Open source, compliance reports | No scope pinning, no signed evidence, architecture not authorization-first |

### 4.3 Competitive Positioning Matrix

| Capability | IshAstra | Tenable | Rapid7 | Burp Ent | Nuclei | OpenVAS |
|------------|----------|---------|--------|----------|--------|---------|
| Default-deny scope gate | TLA+ verified | No | No | No | No | No |
| DNS rebinding prevention (pinning) | Layer 3 | No | No | No | No | No |
| Signed evidence bundles (Ed25519) | Offline verify | No | No | No | No | No |
| Tamper-evident audit chain (HMAC) | Yes | No | No | No | No | No |
| NRB/NTA/NCSP auto-mapping | 69 controls | Partial (generic) | Partial (generic) | No | No | Partial (generic) |
| Multi-tenant isolation (RLS) | PostgreSQL RLS | Yes | Yes | No | No | No |
| Egress gateway (CONNECT proxy) | Capability tokens | No | No | No | No | No |
| Nepali localization (Devanagari, BS, NPR) | Native | No | No | No | No | No |
| Self-hosted, air-gap ready | Yes | Yes | No | Yes | Yes | Yes |
| Open source (Apache-2.0) | Yes | No | No | No | Yes | Yes |
| Cost (annual, 10 targets) | **₨0 license** | ₨80L+ | ₨60L+ | ₨40L+ | ₨0 | ₨0 |

> **Competitive Reality Check**: IshAstra wins on architecture, not feature parity. Tenable has 100x more vulnerability checks. Burp has better web crawling. Nuclei has more templates. But none can prove the assessment was authorized. In regulated markets, that proof is the difference between "audit passed" and "audit failed." The moat is the scope gate + evidence chain. Everything else (scanners, templates, reports) is commodity. Competitors would need to rewrite their core architecture to add default-deny authorization — a 2-3 year engineering effort that breaks backward compatibility.

---

## 5. IshAstra's Defensible Advantages {#moats}

### Advantage 1: TLA+ Verified Authorization Gate

**6 invariants, 21M+ states model-checked**
- DefaultDeny — every connection denied unless explicitly allowed
- Pinning — destination IP fixed at validation time (no DNS rebinding)
- NoRebinding — TOCTOU eliminated between check and connect
- Isolation — per-tenant scope via ContextVar
- RevocationFreshness — stale scope docs rejected via signed `issued_at`
- BreakGlass — emergency access with full audit trail

*No competitor has formally verified their authorization logic.*

### Advantage 2: Cryptographic Evidence Chain

**Ed25519-signed bundles + HMAC-SHA256 audit chain**
- Every gate decision → signed receipt
- Every finding → pinned to scope + timestamp
- Offline verification: `ishastra bundle --verify` needs no IshAstra install
- Auditor can verify: grant signature, issuer trust, chain integrity, scope compliance, gate key

*Transforms "trust us" into "verify the math."*

### Advantage 3: Regulatory Compliance as Code

**69 controls mapped across NRB/NTA/NCSP**
- Finding → auto-tagged with control references
- Report → compliance matrix generated automatically
- Policy → enforcement mapped to specific directive sections
- Buyer question: "Which NRB control does this finding map to?" → Answer in 1 click

*Competitors: manual mapping by consultants. IshAstra: automated.*

### Advantage 4: Nepali Localization (Native, Not Translated)

- Devanagari script rendering in reports/UI
- Bikram Sambat calendar (BS ↔ AD conversion)
- NPR currency with lakh/crore formatting (₨1,23,45,678.90)
- Nepali language strings (extensible i18n framework)

*Zero global vendor has this. Local consultancies build it per-project.*

### Advantage 5: Architecture — Authorization-First, Not Scanner-First

- Scanners are adapters plugged into the scope gate
- External tools (Nuclei, Nmap, SQLMap, Nikto) run behind egress gateway
- Template allowlist enforced at adapter startup (configurable)
- Capability tokens (Ed25519 JWT, TTL ≤ 900s) gate every outbound connection

*Competitors bolt authorization on top. IshAstra builds on top of it.*

### Advantage 6: Open Source + Self-Hosted = Zero Procurement Friction

- Apache-2.0 — use commercially, modify, redistribute
- No license keys, no phone-home, no feature gating
- Runs in air-gapped networks (banks, gov, defense)
- Pilot → production via operational dependency, not contract negotiation

### Sustainability Assessment

| Advantage | Durability | Time to Replicate | Competitor Response |
|-----------|------------|-------------------|---------------------|
| TLA+ Verified Gate | High | 2-3 years (architectural rewrite) | Unlikely — breaks existing product |
| Evidence Chain | High | 1-2 years | Possible as add-on, not core |
| Compliance Mapping | Medium | 6-12 months (data entry) | Likely — but generic, not localized |
| Nepali Localization | High | 3-6 months | Unlikely — too niche for global vendors |
| Authorization-First Arch | High | 2-3 years | Unlikely — fundamental redesign |
| Open Source Model | Medium | Immediate (license change) | Unlikely — conflicts with SaaS revenue |

---

## 6. Buyer Personas & Objection Handling {#buyer}

### 6.1 Primary Personas

#### Persona A: CISO / Head of InfoSec (Class A Bank)
- **Demographics:** 35-50, CISSP/CISM, reports to Board Risk Committee
- **Goals:** Pass NRB audit cleanly, reduce consultant spend, demonstrate program maturity
- **Pain:** Quarterly VAPT = 4× consultant coordination, scope docs via email, findings in PDFs, auditor asks "prove this was authorized"
- **Trigger:** Audit finding on "unauthorized scan activity" or consultant missed deadline

#### Persona B: CTO / NOC Lead (Telco/ISP)
- **Demographics:** 30-45, telecom background, owns network security
- **Goals:** NTA Byelaw compliance, SS7/Diameter/5G security, minimize service disruption during scans
- **Pain:** Scanners crash Diameter stack, scope drift into customer networks, no evidence for regulator
- **Trigger:** NTA audit, peer breach, 5G rollout mandate

#### Persona C: Director, Cyber Security (Gov Ministry / Critical Infra)
- **Demographics:** 40-55, policy background, manages multi-vendor assessments
- **Goals:** NCSP 2080 compliance, sector-wide visibility, standardized evidence for Parliament/OAG
- **Pain:** 5 vendors × 5 report formats, no chain of custody, can't consolidate findings
- **Trigger:** National cyber drill, OAG audit, new sector mandate

#### Persona D: Practice Lead (MSSP / Consultancy)
- **Demographics:** 30-40, OSCP/OSCE, delivery-focused
- **Goals:** Differentiate from "Nessus runners", deliver client-ready evidence, staff efficiency
- **Pain:** Junior analysts forget scope, manual SARIF cleanup, client asks for "proof of authorization"
- **Trigger:** Lost bid to competitor with "better reporting", staff burnout

### 6.2 Top 10 Buyer Objections & Responses

| # | Objection | Root Cause | IshAstra Response (Evidence-Based) |
|---|-----------|------------|-------------------------------------|
| 1 | "Why not just run Nuclei/Nmap directly? It's free." | Perceives IshAstra as wrapper | **Scope gate + egress proxy + evidence chain.** Direct Nuclei = no authorization proof, interactsh callbacks leak data, no compliance mapping. IshAstra's allowlist = 6 Nuclei categories + 10 Nmap scripts, enforced at runtime. [See Template Allowlist doc](docs/adapters/template-allowlist.md). |
| 2 | "We already have Tenable/Qualys. Why add another tool?" | Incumbent lock-in, budget allocated | **Different category.** Tenable = vulnerability management (continuous). IshAstra = authorized assessment execution (point-in-time, evidence-grade). They complement: Tenable finds vulns → IshAstra validates remediation with proof. Import Tenable findings via SARIF. |
| 3 | "No third-party audit? No SOC2? No ISO27001?" | Risk aversion, procurement policy | **Transparent: [CLAIMS.md](CLAIMS.md) lists every claim with verification status.** "No audit" is explicit. Architecture is open for review. Self-hosted = you control the data. Pilot in your environment = your validation. Competitors' certifications don't cover your scope enforcement. |
| 4 | "Single-host PostgreSQL? No HA? Not production-ready." | Infrastructure standards | **Documented constraint, not a bug.** [ARCHITECTURE.md §Deployment Constraints](ARCHITECTURE.md#L312): "PostgreSQL is single-host — no HA, replication or automated failover." For pilot: SQLite zero-dep. For production: single-host PG + your HA (Patroni, streaming replica). We don't fake enterprise features. |
| 5 | "Template allowlist limits coverage. We need full Nuclei." | Fear of missing vulns | **Intentional trade-off.** Allowlist = 6 categories (exposures, tokens, CVE-2024, misconfig, tech). Excluded: interactsh, fuzzing, exploits, brute-force, pre-2024 CVEs. **Customizable via `ISHASTRA_TEMPLATE_ALLOWLIST`** — your change control board approves additions. Every template run traceable to allowlist version. |
| 6 | "We need Kubernetes / multi-node / auto-scaling." | Platform team requirements | **`ISHASTRA_QUEUE_MODE=k8s-jobs` (experimental)** provides pod-per-job isolation with network policies. Queue durability ≠ HA. Current sweet spot: single-host PG + k8s workers. Full multi-node HA on roadmap post-P1. |
| 7 | "Our auditors won't accept a tool they haven't seen." | Regulatory conservatism | **Evidence bundle is offline-verifiable.** Auditor runs `ishastra bundle --verify` — no install, no network. Verifies: Ed25519 grant signature, HMAC chain integrity, scope compliance, gate key. Math doesn't care about vendor recognition. |
| 8 | "Python? Single-threaded worker? Performance?" | Technical bias | **Scope gate is the bottleneck, not scanning.** Adapters run in thread pool (configurable). Rate limiter enforces RoE. For volume: horizontal workers via PG queue (`FOR UPDATE SKIP LOCKED`) or Redis Streams. 163 scope tests + 60 adapter tests passing. |
| 9 | "What about SS7/Diameter/GTP/5G testing?" | Telco-specific need | **4 NTA-mapped controls + adapter framework.** No built-in SS7 scanner (too specialized). **Adapter SDK** lets you plug in proprietary telecom scanners behind scope gate + egress gateway. IshAstra provides the authorization layer; you bring the protocol expertise. |
| 10 | "Open source = no support. Who do we call at 2 AM?" | Procurement requires SLA | **No SLA offered — by design.** Community support via GitHub. **MSSP channel:** Partner consultancies offer supported deployments + SLA. IshAstra enables their margin; they own the client relationship. [SUPPORT.md](SUPPORT.md) sets expectations. |

---

## 7. Go-to-Market Strategy {#gtm}

### 7.1 Phase 0: Foundation (Months 0-2) — Current

**Objective:** Make the product demoable, auditable, and pilot-ready

- Documentation honesty: CLAIMS.md, README disclaimers, ARCHITECTURE.md constraints — done
- Template allowlist docs: Buyer-facing objection handling — done
- Configurable DNS concurrency: `ISHASTRA_MAX_CONCURRENT_RESOLUTIONS` — done
- PyPI publish + trusted publishing: `pip install ishastra` works on clean machine
- OpenSSF Best Practices badge: Register at bestpractices.dev
- Branch protection + required reviews: GitHub settings
- 24-hour soak test: Mid-flight kill → no lost queued jobs (publish results)
- CI coverage gaps: Redis-streams, SAML, PDF export in CI

### 7.2 Phase 1: Nepal Beachhead (Months 2-8)

**Objective:** 3-5 reference pilots in Class A banks + 1 telco + 1 MSSP

#### Channel Strategy

| Channel | Approach | Target | Timeline |
|---------|----------|--------|----------|
| Direct — Class A Banks | CISO intro via NRB network, "free pilot = 1 quarterly VAPT cycle" | 3 banks | Months 2-5 |
| Direct — Telco | CTO/NOC lead via NTA contact, focus on SS7/Diameter scope control | 1 telco | Months 3-6 |
| Channel — MSSP/Consultancy | "White-label evidence layer" — they run scans, IshAstra provides scope gate + signed bundles | 2 firms | Months 4-8 |
| Community — Security Researchers | Bug bounty on scope gate, TLA+ model, adapter isolation | Credibility | Ongoing |

#### Pilot Structure (Zero-Friction)

1. **Week 1:** Deploy via Docker Compose (SQLite) in air-gapped VLAN. `ishastra demo` seeds sample data.
2. **Week 2:** Configure scope.json for one authorized target (staging env). Run `web-deep` profile.
3. **Week 3:** Generate SARIF + HTML + Evidence Bundle. Auditor verifies offline.
4. **Week 4:** Retrospective: time saved, auditor feedback, feature gaps.

#### Success Criteria per Pilot

- Scope gate blocks 100% of unauthorized targets in adversarial test
- Evidence bundle verifies offline without IshAstra installed
- Compliance matrix maps findings to NRB/NTA controls automatically
- Team runs second assessment without vendor assistance
- Decision: "Use for next quarterly cycle" or documented blocker

### 7.3 Phase 2: Nepal Scale + India Entry (Months 8-18)

**Objective:** 15+ production deployments, India pilot program

- **Nepal:** Convert pilots → annual contracts (infrastructure + support via MSSP partners)
- **Product:** SAML/OIDC hardening, PDF export CI, retention policies, scheduler HA
- **Localization:** Hindi/Marathi strings, INR formatting, Indian calendar (optional)
- **Compliance:** Map RBI Master Direction + CERT-In controls (reuse NRB framework)
- **Channel:** 2-3 Indian MSSP partners (tier-2 cities focus: Pune, Ahmedabad, Kochi)
- **Marketing:** "Built for NRB, ready for RBI" — regulatory continuity narrative

### 7.4 Phase 3: South Asia Platform (Months 18-36)

**Objective:** Regional leader in authorized assessment

- **Multi-region deployment:** Single control plane, per-country data residency
- **Compliance marketplace:** Community-contributed control mappings (Bangladesh Bank, CBSL, BSP, SBV, OJK)
- **Adapter ecosystem:** Certified adapters for telecom (SS7), industrial (Modbus/ICS), cloud (AWS/GCP/Azure config)
- **Partner program:** MSSP certification, revenue share on supported deployments
- **Open core consideration:** Advanced features (ML deduplication, attack path modeling) as paid modules — only if community demands

---

## 8. Pricing & Packaging {#pricing}

### Philosophy: Open Source First, Services Second

**No license fees. Ever.** Apache-2.0 means anyone can self-host for free. Revenue comes from:

1. **Managed deployment:** MSSP partners charge for setup, hardening, 24/7 operations
2. **Support subscriptions:** SLA-backed support via certified partners (not IshAstra directly)
3. **Training/Certification:** "IshAstra Authorized Assessor" program for consultants
4. **Custom adapters:** Proprietary protocol adapters (SS7, Modbus, proprietary APIs) — built on SDK

### 8.1 Recommended Partner Pricing (Indicative)

| Tier | Scope | Partner Monthly Fee | Includes |
|------|-------|---------------------|----------|
| Pilot | ≤5 targets, 1 tenant, SQLite | Free (community) | GitHub issues, docs, Discord |
| Professional | ≤50 targets, 3 tenants, PostgreSQL, SAML | ₨3-5L/mo | Business hours support, quarterly health check, upgrade assistance |
| Enterprise | Unlimited targets, multi-org, k8s-workers, custom adapters | ₨10-20L/mo | 24/7 SLA, dedicated engineer, custom compliance mapping, adapter dev |
| Government | Air-gapped, multi-sector, data residency, audit-ready | Project-based | On-prem deployment, staff training, evidence bundle notarization |

### 8.2 Cost Comparison (Annual, 20 Targets, Quarterly VAPT)

| Solution | License | Infra | Consultant Days | Total (Est.) | vs IshAstra |
|----------|---------|-------|-----------------|--------------|-------------|
| Tenable.io + Consultant | ₨80L | ₨10L (cloud) | ₨40L (80 days × ₨50k) | ₨1.3Cr | Baseline |
| Rapid7 + Consultant | ₨60L | ₨10L | ₨40L | ₨1.1Cr | -15% |
| Burp Ent + Consultant | ₨40L | ₨5L | ₨50L (web-only, more manual) | ₨95L | -27% |
| Nuclei/Nmap (DIY) | ₨0 | ₨5L | ₨1Cr (200 days × ₨50k — manual scope, reporting, compliance) | ₨1.05Cr | -19% |
| **IshAstra + MSSP Partner** | **₨0** | **₨5L** | **₨20L (40 days — automated scope, evidence, compliance)** | **₨25L** | **-81%** |
| **IshAstra Self-Hosted (In-house team)** | **₨0** | **₨5L** | **₨10L (20 days — internal staff)** | **₨15L** | **-88%** |

**The 80%+ cost reduction comes from:** automated scope enforcement (no manual checklists), signed evidence bundles (auditor accepts without re-verification), compliance auto-mapping (consultant doesn't map controls), multi-tenant isolation (one platform, many assessments).

---

## 9. Product Roadmap {#roadmap}

### 9.1 Immediate (Q1 2027) — Pilot Readiness

| Item | Owner | Exit Criterion |
|------|-------|----------------|
| PyPI trusted publishing | Core team | `pip install ishastra && ishastra demo` works on clean VM |
| OpenSSF Best Practices badge | Core team | Badge on README, passing all criteria |
| Branch protection + required checks | Core team | main protected, 1 review + CI pass required |
| 24h soak test published | Core team | Blog post + artifact: mid-flight kill → zero lost jobs |
| CI: redis-streams, SAML, PDF | Core team | Green in CI matrix |
| Parser fuzzing (Hypothesis) | Core team | Scope parsing + URL handling fuzz targets in CI |
| SECURITY-INSIGHTS.yml | Core team | Validates against OpenSSF schema |

### 9.2 Short-term (Q2-Q3 2027) — Nepal Production Hardening

| Item | Impact | Effort |
|------|--------|--------|
| PostgreSQL HA documentation + Patroni example | Unblocks production deployments | Medium (docs + example compose) |
| Scheduler HA (leader election via PG advisory locks) | No duplicate scheduled jobs | Medium |
| Retention policy UI + API | Compliance: auto-purge per policy | Low |
| Finding SLA tracking + escalation webhooks | NRB 11/076 remediation tracking | Medium |
| Nepali language pack (100% UI strings) | Local buyer requirement | Low (community contribution) |
| Bikram Sambat calendar in all reports | Regulatory report standard | Low |
| NPR lakh/crore in all exports | Board-ready reports | Low |
| Independent security review (scope gate) | Credibility marker | High (external, budget needed) |

### 9.3 Medium-term (Q4 2027 - Q2 2028) — India & Regional Expansion

| Item | Impact | Effort |
|------|--------|--------|
| RBI Master Direction + CERT-In control mapping | India market entry | Medium (data entry + validation) |
| Hindi/Marathi/Bengali i18n | India/Bangladesh buyers | Medium (community) |
| Multi-region control plane (single API, per-country data) | Regional MSSP play | High (architecture) |
| Certified Adapter Program (SS7, Modbus, Cloud) | Ecosystem revenue | Medium (SDK + certification process) |
| MSSP Partner Portal (deployment templates, billing) | Channel scale | Medium |
| Attack Path Modeling (findings → graph → blast radius) | Differentiation vs scanners | High (R&D) |
| ML Finding Deduplication (cross-adapter, cross-cycle) | Noise reduction | High (R&D) |

### 9.4 Strategic Bets (Invest If Traction Proven)

- **Hosted single-tenant (not multi-tenant SaaS):** Dedicated IshAstra instance per customer, operated by partner. Preserves data sovereignty.
- **Evidence Notarization Service:** Timestamp findings on blockchain (OpenTimestamps) or national PKI for non-repudiation.
- **Regulatory Reporting Automation:** Generate NRB/NTA/NCSP prescribed report formats directly.
- **Threat Intelligence Integration:** Auto-enrich findings with Nepali/Asian threat actor context.

---

## 10. Risks & Mitigations {#risks}

### Critical Risks

| Risk | Probability | Impact | Mitigation |
|------|-------------|--------|------------|
| No third-party audit → enterprise procurement blocks | High | High | CLAIMS.md transparency; pilot-first (no procurement); MSSP partner absorbs risk; budget for audit in Year 2 |
| Single-host PG = single point of failure | Medium | High | Documented constraint; Patroni/streaming replica guide; k8s-jobs for worker HA; not faking enterprise features |
| Global vendor adds authorization gate (Tenable/Rapid7) | Low (2-3 yr) | High | Architectural moat — they'd break backward compat; focus on niche (Nepal/Asia) they ignore; move upstack to evidence/compliance |
| Key maintainer burnout (bus factor = 1-2) | Medium | High | Open governance (GOVERNANCE.md); recruit 2-3 core committers from MSSP partners; documented onboarding |
| Regulatory change invalidates compliance mappings | Low | Medium | Mappings as data (YAML), not code; quarterly review cycle; community PRs for updates |

### High Risks

| Risk | Probability | Impact | Mitigation |
|------|-------------|--------|------------|
| MSSP partners don't materialize / can't sell | Medium | High | Direct sales parallel track; "white-label evidence" pitch; partner enablement kit (slides, demo env, pricing) |
| Template allowlist too restrictive → buyer rejection | Medium | Medium | Custom allowlist via env var; documented exclusion rationale; "add your templates after review" workflow |
| Python performance at scale (100+ concurrent jobs) | Low | Medium | Horizontal workers via PG queue; rate limiting; scope gate is bottleneck not scanning; profile before optimize |
| Community contributions stall (no PRs) | Medium | Medium | Good-first issues (#7-16); responsive review; contributor guide; hackathon at Nullcon/Seasides |
| Indian market entry fails (different dynamics) | Medium | High | Partner-led, not direct; tier-2 city focus; RBI mapping as data not code; Hindi i18n community-driven |

### Medium Risks (Manageable)

- **SAML/OIDC edge cases:** Test matrix expansion in CI; document known limitations
- **PDF export rendering differences:** WeasyPrint quirks; provide HTML as canonical, PDF as convenience
- **k8s-jobs experimental status:** Clear labeling; don't oversell; gather feedback from early adopters
- **Nuclei template updates break allowlist:** Version pinning; CI test against nuclei template repo; semver allowlist schema
- **Competitor FUD ("open source = insecure"):** CLAIMS.md + threat model + audit chain = transparent security posture

---

## 11. Success Metrics (KPIs) {#kpis}

### 11.1 Leading Indicators (Monthly)

| Metric | Target (Month 6) | Target (Month 12) | Target (Month 24) |
|--------|------------------|-------------------|-------------------|
| Active pilots (Nepal) | 3 | 8 | 15 |
| Pilot → production conversion | — | 50% | 70% |
| MSSP partners signed | 1 | 3 | 6 |
| GitHub stars / forks | 200 / 30 | 500 / 80 | 1500 / 250 |
| Community PRs merged/month | 2 | 5 | 15 |
| Scope gate bypass attempts (bug bounty) | 0 critical | 0 critical | 0 critical |
| Documentation page views (Nepal/India) | 500/mo | 2000/mo | 10000/mo |

### 11.2 Lagging Indicators (Quarterly)

| Metric | Target (Q2 2027) | Target (Q4 2027) | Target (Q4 2028) |
|--------|------------------|------------------|------------------|
| Production deployments (Nepal) | 2 | 8 | 25 |
| Partner-attached ARR | ₨0 | ₨50L | ₨5Cr |
| India pilots | 0 | 3 | 12 |
| Compliance mappings (countries) | 1 (Nepal) | 2 (Nepal + India) | 6 (South Asia) |
| Certified adapters | 0 | 2 | 8 |
| Independent audit completed | No | In progress | Yes (scope gate) |

### 11.3 North Star Metric

**Authorized Assessments Completed with Verified Evidence**

**Definition:** Count of assessment jobs where: (1) scope gate allowed, (2) all adapters completed, (3) evidence bundle generated, (4) offline verification passed.

**Why:** Captures the entire value chain — authorization → execution → evidence → trust. Not "scans run" or "findings found" — those are vanity metrics.

**Target:** 1,000 verified assessments by end of Year 2.

---

## Sources & Methodology

Market sizing based on NRB Directive 11/076 (quarterly VAPT mandate), NTA Byelaw 2078, NCSP 2080 control counts, public bank/telco counts from NRB/NTA annual reports 2023-24, consultant rate benchmarks from Nepal cybersecurity market (₨50k-80k/day). Competitive data from vendor websites, public pricing, feature docs (as of Dec 2026). IshAstra capabilities from codebase audit (scope.py, audit.py, adapters.py, jobs.py, pg_rls.py, template_allowlist.yaml). All estimates labeled; actuals will vary. This is a living document — update quarterly with pilot data.

## Next Actions (This Week)

1. Enable PyPI trusted publishing
2. Register OpenSSF badge
3. Branch protect main
4. Schedule 24h soak test
5. Identify 3 CISO contacts in Class A banks via NRB network
6. Prepare pilot one-pager (this doc → 2-page summary)