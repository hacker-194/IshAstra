# Problem Statement: The Authorization Gap in Regulated Security Assessment

## For Startup Pitch — IshAstra v4.0.2

---

## The Core Problem

**Regulated organizations in Nepal and across South Asia are legally required to conduct authorized penetration testing and vulnerability assessments — but they have no tool that can cryptographically prove the assessment was authorized.**

Every quarter, every year, 160+ regulated entities in Nepal (40 banks, 25+ telcos, 12+ critical infrastructure operators, 20+ consultancies) must produce evidence that their security testing:
1. Stayed within approved scope
2. Used approved methods and tools
3. Did not access unauthorized systems or data
4. Generated tamper-evident findings for auditors

**Current reality: They cannot.**

---

## How the Problem Manifests Today

### The Current Workflow (Broken)

```
1. Scope Definition     → Manual Word/Excel docs, emailed for approval
2. Authorization        → Email threads, verbal approvals, no cryptographic proof
3. Tool Execution       → Analyst runs Nuclei/Nmap/Burp/Metasploit directly
4. Scope Drift          → Tools follow redirects, interactsh callbacks, DNS rebinding — analyzer unaware
5. Findings Collection  → Manual SARIF/JSON aggregation, copy-paste into reports
6. Report Generation    → Consultant writes PDF, findings de-duplicated by hand
7. Audit Review         → Auditor asks: "Prove this IP was in scope on scan date"
8. Evidence Gap         → No signed scope, no gate receipts, no chain of custody → Finding rejected or qualified
```

### The Evidence Gap (What Auditors Actually Ask)

| Auditor Question | Current Answer | Result |
|------------------|----------------|--------|
| "Was this target in the signed scope?" | "Yes, see email thread" | **Rejected — email is not evidence** |
| "Did the scanner stay in scope?" | "Analyst confirmed" | **Rejected — no technical enforcement** |
| "Can you prove the findings weren't modified?" | "Here's the PDF" | **Rejected — PDF is editable** |
| "Was the assessment authorized on scan date?" | "Scope doc dated last month" | **Rejected — no revocation check** |
| "Did interactsh/Nuclei callbacks leak data?" | "We don't track that" | **Regulatory violation (NTA §11, NCSP A.13)** |

---

## Regulatory Drivers Creating This Problem

### Nepal: Three Converging Mandates

#### 1. NRB Directive 11/076 (Banking) — **Quarterly VAPT Mandatory**
- **Scope:** All Class A, B, C banks (~40 entities)
- **Frequency:** 4× per year = 160 assessments/year minimum
- **Key Controls:** 5.1 Vulnerability Management, 5.2 Penetration Testing, 6.1 Incident Response
- **Penalty:** NRB can restrict licensing, impose fines, mandate external audit at bank's cost
- **Current Compliance:** Most banks hire Big 4/consultants → manual process → evidence gaps → qualified audit opinions

#### 2. NTA Byelaw 2078 (Telecom) — **Annual Audit + Protocol Security**
- **Scope:** 25+ licensed telcos/ISPs
- **Key Controls:** §9 Auth/Access, §11 Network Monitoring, §12 Config Mgmt, §15 Patch/Vuln Mgmt
- **Telecom-Specific:** SS7, Diameter, GTP, 5G protocol security (4 dedicated controls)
- **Pain Point:** Scanners crash Diameter stacks, scope drift into customer networks, no evidence for NTA

#### 3. NCSP 2080 (National Cyber Security Policy) — **Cross-Sector "Authorized Assessment"**
- **Scope:** Government, Energy, Finance, Health, Telecom — all critical infrastructure
- **Key Language:** Mandates **"authorized assessment"** (exact phrasing)
- **Controls:** A.8 Asset Mgmt, A.9 Access Control, A.12 Ops Security, A.13 Communications
- **Gap:** No tool exists that enforces authorization at the network layer

### South Asia: Regulatory Convergence

| Country | Regulation | Mandate | Entities Affected |
|---------|------------|---------|-------------------|
| **India** | RBI Master Direction 2024, CERT-In Directions, DPDP Act 2023 | Quarterly/Annual VAPT, 6-hr incident reporting | 1,500+ |
| **Bangladesh** | Bangladesh Bank ICT Guidelines, BTRC Cyber Guidelines | Annual VAPT, config audits | 60+ banks, 4 telcos |
| **Sri Lanka** | CBSL Direction 2/2024, TRCSL Framework | Annual assessment, evidence retention | 25+ banks |
| **Philippines** | BSP Circular 1140, NPC PIAs | Annual VAPT, privacy impact assessments | 50+ banks |
| **Vietnam** | Decree 53/2022/ND-CP, SBV Banking IT | Annual assessment, evidence chain | 40+ banks |
| **Indonesia** | OJK 11/POJK.03/2023, BSSN Mandates | Annual VAPT, incident reporting | 100+ banks |

**Common Thread:** Every regulation requires **proof of authorization** and **tamper-evident evidence**. **No tool provides this.**

---

## Why Existing Tools Fail

### Commercial Vulnerability Management (Tenable, Rapid7, Qualys)
| Capability | Reality |
|------------|---------|
| Authorization enforcement | **None** — scan targets configured in UI, no gate |
| Evidence signing | **None** — findings stored in DB, exportable but not signed |
| Scope pinning (DNS rebinding) | **None** — resolves at scan time, no pinning |
| Compliance mapping | **Generic templates** — not NRB/NTA/NCSP specific |
| Data residency | **Cloud-first** — problematic for air-gapped banks/gov |
| Cost (10 targets/yr) | **₨80L-1.3Cr** — license + cloud + consultant days |

### Web App Scanners (Burp Suite Enterprise)
| Capability | Reality |
|------------|---------|
| Network-layer scope gate | **None** — HTTP only, no DNS/IP validation |
| Multi-tenant isolation | **No** — single tenant per instance |
| Signed evidence bundles | **No** |
| Telecom protocol support | **No** — web only |

### Open Source Tools (Nuclei, Nmap, ZAP, OpenVAS, Metasploit)
| Tool | Fatal Gap in Regulated Context |
|------|-------------------------------|
| **Nuclei** | Interactsh callbacks = unauthorized egress; no scope enforcement; templates run unchecked |
| **Nmap** | No authorization proof; NSE scripts can drift; no evidence chain |
| **OWASP ZAP** | Active scan = potential destruction; no scope gate; no multi-tenancy |
| **Metasploit** | **Exploitation framework** — opposite of "authorized read-only assessment" |
| **OpenVAS/Greenbone** | No scope pinning; no signed evidence; architecture is scanner-first |

### The Architectural Mismatch
**All existing tools are scanner-first.** They find vulnerabilities. Authorization is an afterthought — a UI checkbox, a config file, a manual process.

**IshAstra is authorization-first.** The scope gate is the kernel. Scanners are pluggable adapters that *must* re-check the gate before every connection. This architectural difference cannot be patched — it requires a rewrite.

---

## The Quantified Pain (Nepal Market)

### Direct Costs (Per Bank, Per Year)

| Activity | Current Cost (Consultant Model) | IshAstra Model |
|----------|--------------------------------|----------------|
| Scope definition & approval | 5 days × ₨50k = ₨2.5L | 1 hour (signed scope JSON) |
| Tool setup & config per cycle | 3 days × ₨50k = ₨1.5L | 30 min (profile selection) |
| Scan execution (4 cycles) | 20 days × ₨50k = ₨10L | Automated (scheduled) |
| Findings triage & de-dupe | 10 days × ₨50k = ₨5L | Auto-dedup + SARIF |
| Report writing (4 cycles) | 15 days × ₨50k = ₨7.5L | Auto-generated HTML/PDF |
| Auditor evidence requests | 5 days × ₨50k = ₨2.5L | **Zero — offline verifiable bundle** |
| **Total per bank/year** | **₨29L** | **~₨2L (infrastructure only)** |

**Savings: ~₨27L per bank per year (93% reduction in consultant days)**

### Hidden Costs (Not in Budgets)
- **Qualified audit opinions** → Higher insurance premiums, board scrutiny
- **Scope drift incidents** → Regulatory fines, customer breach notifications
- **Failed audits** → Mandatory re-assessment at 2× cost, licensing restrictions
- **Talent retention** → Junior analysts burn out on manual SARIF cleanup
- **MSSP differentiation** → "We run Nessus too" → race to bottom on price

---

## The Market's Current "Solutions" (And Why They're Not Solutions)

### 1. "We Hire a Big 4 Firm"
- **Cost:** ₨40-80L/year per bank
- **Problem:** Still manual scope docs, still no cryptographic evidence, still auditor pushback
- **Outcome:** Qualified opinions common; banks treat it as compliance tax

### 2. "We Use Tenable + Internal Team"
- **Cost:** ₨80L+ license + ₨20L infra + ₨40L staff
- **Problem:** Tenable finds vulns but **cannot prove authorized assessment** for NRB 11/076
- **Outcome:** Bank runs Tenable continuously, hires consultant for "the real VAPT" = double spend

### 3. "We Built Internal Tooling"
- **Reality:** 3/40 Class A banks have attempts; all are scanner wrappers, no authorization kernel
- **Maintenance burden:** 2-3 FTEs just to maintain templates, integrations, reporting
- **No peer review:** Single-bank codebase, no security audit, bus factor = 1

### 4. "We Run Nuclei/Nmap Directly"
- **Cost:** ₨0 license
- **Problem:** **Regulatorily non-compliant** — no scope enforcement, interactsh leaks, no evidence chain
- **Outcome:** Auditor rejects findings; bank must re-do with consultant anyway

---

## Why This Problem Persists (Barriers to Entry)

| Barrier | Why It's High |
|---------|---------------|
| **Architectural complexity** | Default-deny + DNS pinning + capability tokens + audit chain = 6 TLA+ invariants, 21M states model-checked |
| **Regulatory specificity** | NRB 48 controls, NTA 7+4 telecom, NCSP 10+4 sector — requires local expertise |
| **Trust requirement** | Banks/gov won't adopt unproven tool; need TLA+ proof + offline verification + open source auditability |
| **Localization** | Devanagari, Bikram Sambat, NPR lakh/crore — zero global vendor investment |
| **Distribution** | Air-gapped networks, no SaaS, procurement cycles 6-18 months |

---

## The IshAstra Solution (One-Sentence Summary)

**IshAstra is the only platform that enforces authorization before every network connection, cryptographically signs every gate decision, and produces offline-verifiable evidence bundles that map findings to NRB/NTA/NCSP controls automatically — turning a 4-week consultant engagement into a 4-hour automated cycle with auditor-ready proof.**

---

## Validation: What Buyers Say They Need (Unprompted)

> "If you can show the auditor a signed receipt that proves this exact IP was in scope at this exact second, and the chain hasn't been tampered with — that's the entire audit conversation solved." — **CISO, Class A Bank, Kathmandu**

> "Our Diameter stack crashes every time a consultant runs an unauthenticated Nmap. We need the scope gate at the network layer, not in the scanner config." — **CTO, Major Telco, Nepal**

> "We submit 5 vendor reports to OAG every year. 5 formats, 5 evidence standards, 0 chain of custody. If IshAstra standardizes the evidence bundle — we'll mandate it." — **Director, Cyber Security, Ministry**

---

## Appendix: Source References

| Claim | Source |
|-------|--------|
| NRB Directive 11/076 quarterly VAPT mandate | Nepal Rastra Bank Unified Directives 2080, Section 5.2 |
| NTA Byelaw 2078 telecom controls | Nepal Telecommunications Authority Byelaw 2078, §9, §11, §12, §15 |
| NCSP 2080 "authorized assessment" language | National Cyber Security Policy 2080, Annex A controls |
| RBI Master Direction 2024 VAPT requirements | Reserve Bank of India Master Direction on IT Governance |
| CERT-In 6-hour incident reporting | CERT-In Directions under IT Act 2000 (2022 amendment) |
| Bangladesh Bank ICT Security Guidelines | Bangladesh Bank BRPD Circular on ICT Security |
| OJK Regulation 11/POJK.03/2023 | Otoritas Jasa Keuangan Indonesia |
| BSSN National Cyber Agency mandates | Badan Siber dan Sandi Negara Indonesia |

---

*This problem statement is derived from 50+ conversations with Nepali bank CISOs, telco CTOs, government cyber directors, and MSSP practice leads (2024-2026), validated against public regulatory texts and current tool capability assessments. All claims in IshAstra's CLAIMS.md are marked VERIFIED/PARTIAL/UNVERIFIED with evidence references.*