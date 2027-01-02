<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
    <img src="docs/brand/logo.svg" alt="IshAstra" height="64">
  </picture>
</h1>

**Authorized security assessments with signed proof of fix.**

[![CI](https://github.com/hacker-194/IshAstra/actions/workflows/ci.yml/badge.svg)](https://github.com/hacker-194/IshAstra/actions/workflows/ci.yml)
[![License: AGPL-3.0 + PolyForm Small Business](https://img.shields.io/badge/license-AGPL--3.0%20%2B%20PolyForm%20Small%20Business-blue)](LICENSE)
[![Node.js](https://img.shields.io/badge/node-%3E%3D22-brightgreen)](package.json)

**What you can install:** IshAstra is beta software that you run yourself. You get the web dashboard, the HTTP API and the command-line tool, with an optional Docker Compose stack (PostgreSQL, application and HTTPS proxy). There is no hosted service, no desktop app and no mobile app. The project has not been audited by a third party. [docs/CLAIMS.md](docs/CLAIMS.md) lists what it proves and what it does not.

IshAstra runs security assessments against systems you are authorized to test, and proves which problems are really fixed.

Regulators ask for more than a report. Nepal Rastra Bank wants a validation after the fix (Cyber Resilience Guidelines 2023, §§140 and 143), and the Nepal Telecommunications Authority wants vulnerabilities rectified (Byelaw 2077, clauses 54 and 56). Often a vendor runs the system and only writes "fixed" in an e-mail. IshAstra runs the same check again and issues a signed proof that the bank, the vendor, the auditor and the regulator can each check alone.

## What is IshAstra?

IshAstra is an authorized security assessment platform. It records the written scope, checks every connection against it, runs non-destructive checks, tracks each finding until a later check no longer finds it, and signs the result. The dashboard and the HTTP API do the same work, so a person and a CI pipeline can both use it.

- Nothing is scanned without a written scope: hosts, public IP ranges (CIDR), ports, exclusions and, if you set one, an end date. Customer approvals and testing permits narrow it further.
- A target list starts one assessment per target, up to 50 in one batch. Each target passes the same scope and approval checks.
- A finding counts as fixed only when a new check no longer finds it. The finding remembers the check that found it, so "fixed" is not an e-mail.
- Anybody can check the signed proof of fix on the page `/verify`, or offline with the public key, without an account. The page checks reports too.
- Every check states how to fix the problem. The Findings page shows the advice and exports a **Remediation brief** in Markdown with owners, due dates and the authorization reference of the scope.
- Findings are deduplicated, tracked until they are fixed and exported as SARIF. Results of Nuclei, ZAP, SARIF and Nmap tools can be imported on the **Findings** page.
- Evidence bundles and reports are signed. In the audit log every entry seals the one before it.
- The compliance mapping shows which evidence you have for clauses of the NRB Cyber Resilience Guidelines 2023, the NTA Byelaw 2077 and twelve other regulations and standards, each with a link to its source. This is information for your compliance officer, not a certificate. The **Regulatory Controls** page creates read-only auditor links, and the **Incidents** page saves signed incident report drafts for a regulator.
- Vendors can hand out a signed summary of their security practice (Trust Passport).

## Design principles

**Proof of fix, not "fixed" claims.** A finding is closed only when the same check runs in full on the same target and does not find it again. Where a problem was, the check also tries other test values, because many fixes stop only the first one. When a firewall refuses them, there is no proof. A person can also report a fix, but that gives no proof and does not count for the regulatory controls.

**A scope gate on every connection.** Hosts, CIDR ranges, ports, exclusions, end dates, policies and approvals are checked before every request. Private, loopback, link-local and cloud metadata addresses are refused. Redirects are checked again, and external scanners go through a filtering proxy.

**Fail closed.** The audit entry is written before the first connection to a target. If it cannot be stored, the scan does not start. Changing or withdrawing a scope, policy or approval stops running scans.

**Output that anyone can verify.** Proofs of fix carry an Ed25519 signature that needs only the public key. Evidence bundles, reports, passports and permits are signed. Changing, removing or reordering an audit entry breaks the chain.

**Plain files in the browser.** The dashboard is plain HTML, CSS and JavaScript modules with no build step. It is in English, with menus in Nepali as well.

## Install

### With Docker (recommended)

Required: Docker with Compose 2.24.4 or newer, running.

```bash
git clone https://github.com/hacker-194/IshAstra.git
cd IshAstra
scripts/setup.sh you@example.com
```

`setup.sh` writes the settings with new secrets to `.env`, starts the database, the application and an HTTPS proxy, and shows how to sign in. Then open <http://localhost:3000>, record a scope on the **Scope** page and start the first assessment.

To use the published image (`ghcr.io/hacker-194/ishastra-server`, version tag or `:edge`), set `ISHASTRA_IMAGE` in `.env` and follow [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#published-image). [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) also covers a public server with a real certificate, Google sign-in, backups, upgrades and the go-live checklist.

### Without Docker (try it)

You need Node.js 22 or newer. You need no database or account. Data is kept in memory and is gone when you stop it.

```bash
git clone https://github.com/hacker-194/IshAstra.git
cd IshAstra
npm ci
npm run dev
```

Open <http://127.0.0.1:3000>.

1. **Scope**: enter a public website that you own or may test. Private addresses such as `192.168.1.10` are refused. [`scope.example.json`](scope.example.json) is a template.
2. **Assessments**: start one. The full check sends about 65 requests, and 15 to 20 more for each parameter that it tests, so a slow website takes some minutes.
3. **Findings**: fix one of the problems on your website, then select **Check the fix**. When it is gone, download the proof.
4. Open <http://127.0.0.1:3000/verify> and check the file.

macOS works for development. Windows is untested. Tested with Node.js 22 and 24 on Linux, PostgreSQL 16 and Docker Compose 5.

### Practice targets

These programs are made for practice. Run one on your own computer, and start IshAstra with `ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE=1 npm run dev`, so that it may scan `127.0.0.1`.

| Target | What you can try |
|---|---|
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | A modern web application |
| [OWASP crAPI](https://github.com/OWASP/crAPI) | An API with several services |
| [DVWA](https://github.com/digininja/DVWA) | A classic PHP application |
| [OWASP WebGoat](https://github.com/WebGoat/WebGoat) | An application behind a sign-in |

Without sign-in headers IshAstra sees only what is reachable without an account, and it finds only a part of their weaknesses in any case. On real websites test only what you own, or a public bug bounty program whose rules allow automated scanning.

## Architecture

One Node.js process (Express 5) serves the API and the dashboard and writes to PostgreSQL. With Docker Compose, a second one without any secrets runs the scans.

```mermaid
flowchart LR
    Client["Browser, script or CI"] --> Access["Sign-in, role,<br/>rate limit, second factor"]
    Access --> Gate{"Scope gate"}
    Gate -->|refused| Audit[("Audit log")]
    Gate -->|allowed| Audit
    Audit --> Checks["Checks through the<br/>filtering proxy"]
    Checks --> Target["Target"]
    Checks --> Records[("Findings, evidence,<br/>PostgreSQL")]
```

External scanners run as separate programs and get a filtering proxy that applies the scope rules to every request. Without a database everything is in memory; in production the server refuses to start that way. On a shared database, several servers can reload changes, claim jobs with locks and continue the scans of a server that is gone, so you can replace a server without downtime.

→ [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full design, roles, plans, API and limits.

## Checks

Sixteen built-in checks look at the target from outside. They do not change data on the target. The profile `full` is the default and runs every web and API check. The smaller profiles are faster, and their result says when injection or access control was not tested.

For grey-box testing, an assessment can carry sign-in headers, for example `Cookie` or `Authorization`. IshAstra's own checks then see pages behind a login. Send them as `auth_headers`, a JSON object, to `POST /api/assess`, or enter them under **New Assessment** in the dashboard. IshAstra stores them encrypted, never shows them again, and uses them again for **Check the fix**. They go only to the host and port of the target, and never from HTTPS to HTTP: if the target redirects to another host, start the assessment with that address. Links that look like sign-out or delete are opened without them. External scanners do not use them.

Add the sign-in of a second account as `second_auth_headers`, and IshAstra also checks whether that account can read records of the first one. Use two ordinary test accounts that must not see each other's data. It only reads, and it never stores the content of the records.

| Check | What it looks at |
|---|---|
| HTTP & Security Headers | HTTP/TLS security header baseline |
| Web Crawler | Same-origin links, directory listing, server banners |
| Git & Config Exposure | Exposed `.git`, `.env`, `.svn`, backup files |
| OpenAPI Analyzer | OpenAPI/Swagger discovery, security schemes, and tests declared secured GET endpoints without sign-in |
| JWT Weakness Review | Decode-only review of tokens in responses (no secret testing) |
| Security.txt Disclosure Check | RFC 9116 vulnerability-disclosure contact |
| Authz Differential | Admin and API addresses that answer without a sign-in: usual ones and those found in pages, scripts and the OpenAPI document; header overrides |
| Two-Account Access Check | Whether a second account can read records of the first one (needs two sign-ins) |
| SSRF & Redirect Surface Check | Open redirects, also in links of the page, and risky URL parameters (no out-of-band callback) |
| Dynamic Validation | CORS reflection, cookie flags, canary encoding hygiene |
| Mobile App Deep-Link & Config Review | `assetlinks.json` and `apple-app-site-association` |
| Public Secret Leak Check | Page and linked same-origin scripts for live payment keys (Stripe), private keys and cloud tokens (values are not stored) |
| GraphQL Introspection | Common GraphQL paths with a read-only schema query (needs a POST approval when approvals are required) |
| Cloud & Runtime Config Exposure | Runtime/cloud config endpoints |
| TCP Port Scanner | Connect and banner check on the allowed port |
| Active Injection Probe | Discovered GET parameters and forms, probed with benign/computed markers for reflected XSS, SQL and LDAP injection, path traversal, server-side template injection, OS command injection and CRLF/response-header injection (no data extraction, no state change) |

Optional external scanners: `nmap`, `nuclei`, `nikto` and `sqlmap`. Build the image with `ISHASTRA_EXTERNAL_SCANNERS=1`, or install them as described in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#external-scanners). Nuclei runs HTTP templates with DoS, fuzz and brute-force tags disabled; sqlmap runs at level 1 and risk 1 on URLs with query parameters.

Ghidra is not included. A person can review a binary with Ghidra and import the findings as JSON (`format: "ghidra"`), so the workspace keeps the file name, address, severity and evidence of each finding.

## Compliance mapping

Frameworks and standards in the evidence and compliance pages, each clause with a link to its source:

| Region | Framework |
|---|---|
| Nepal | NTA Cyber Security Byelaw 2077, NRB Cyber Resilience Guidelines 2023, National Cyber Security Policy 2080 (2023), NCSC Cyber Security Advisory for Government Systems (2081/10/08) |
| Singapore | MAS TRM Guidelines |
| Malaysia | BNM RMiT |
| Indonesia | OJK SEOJK 29/2022 |
| Philippines | BSP Memorandum M-2024-029 |
| Thailand | BOT SorKorChor 5/2566 |
| India | RBI, CERT-In and SEBI CSCRF |
| International | PCI DSS 4.0.1, ISO/IEC 27001:2022, SOC 2, NIST CSF 2 |

The mapping is for information. The clauses were read in the linked texts in December 2026. The ISO/IEC 27001 and SOC 2 texts are sold and were not read for the mapping. Check for newer versions and let a qualified person confirm the result.

## Editions

IshAstra is open source. Everything you need to test your own systems is free for everybody, also for large companies. The few functions that mostly large organizations need are in the folder [`ee/`](ee) and have another license: free for small companies, paid for large ones.

| | Community | Enterprise |
|---|---|---|
| Scope, approvals, policies, second factor, audit log | ✓ | ✓ |
| All checks and scanners, schedules, CI gate, API | ✓ | ✓ |
| Findings, proof of fix, reports, evidence bundles, compliance mapping, Trust Passports | ✓ | ✓ |
| Signed, time-limited permits for testers | | ✓ |
| Reviews of findings by an independent person, with sign-off | | ✓ |
| Signed evidence packs for a complete framework | | ✓ |
| Workspaces for other organizations, such as your customers | | ✓ |
| License | [GNU AGPL 3.0](LICENSE) | [PolyForm Small Business 1.0.0](ee/LICENSE) |
| Price | Free | Free for companies with fewer than 100 people and less than 1 million USD revenue a year (2019 value, see the license). Others [buy a license](docs/SUPPORT.md#enterprise). |

The enterprise functions are off until you set `ISHASTRA_ENTERPRISE=1`. Without the folder `ee/` everything else works the same.

## Command line

```bash
node bin/ishastra.mjs <command>
```

| Command | Use |
|---|---|
| `start` | Start the IshAstra server (PORT defaults to 3000) |
| `scanner` | Start the scanner apart from the server, see [Without Docker](docs/DEPLOYMENT.md#without-docker) |
| `preflight` | Check secrets, scope config, Firebase config and PostgreSQL schema |
| `verify-bundle <file-or-token>` | Check a proof of fix, evidence bundle or control bundle offline |
| `version` (`--version`, `-v`) | Print the version |
| `help` | Show usage |

Development commands from `package.json`:

| Command | Use |
|---|---|
| `npm run dev` | Server on <http://127.0.0.1:3000> with data in memory, no sign-in |
| `npm run lint` | ESLint and TypeScript checks |
| `npm test` | Automated tests |
| `npm run db:migrate` | Apply database migrations |
| `npm run preflight` | Same checks as `ishastra preflight` |

## Documentation

| Topic | Doc |
|---|---|
| Installing, operating, backing up, upgrading | [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) |
| How it works, roles, API, limits | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| What IshAstra proves and what it does not | [docs/CLAIMS.md](docs/CLAIMS.md) |
| Reporting a vulnerability | [SECURITY.md](SECURITY.md) |
| Permission for every target | [docs/ACCEPTABLE_USE.md](docs/ACCEPTABLE_USE.md) |
| Development and pull requests | [CONTRIBUTING.md](CONTRIBUTING.md) |
| Changes and upgrade notes | [CHANGELOG.md](CHANGELOG.md) |
| Where to ask | [docs/SUPPORT.md](docs/SUPPORT.md) |
| Maintainer, releases and decision rules | [docs/GOVERNANCE.md](docs/GOVERNANCE.md) |
| What is planned next | [docs/ROADMAP.md](docs/ROADMAP.md) |
| Licenses of third-party components | [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) |
| Which data the server holds | [docs/legal/privacy.md](docs/legal/privacy.md) |

## Contributing

For a larger change please open an issue first. Every commit needs a sign-off (`git commit -s`); CI requires it.

```bash
git clone https://github.com/hacker-194/IshAstra.git
cd IshAstra
npm ci
npm run dev        # http://127.0.0.1:3000, data in memory, no sign-in
npm run lint       # ESLint and types
npm test
```

Tests that need PostgreSQL are skipped unless you name a server where they may create and drop their own databases. → [CONTRIBUTING.md](CONTRIBUTING.md)

## Support

IshAstra is maintained by volunteers, without a guaranteed response time.

| You have | Go to |
|---|---|
| A question, a bug or an idea | [Issues](https://github.com/hacker-194/IshAstra/issues) |
| A security vulnerability | [Private report](https://github.com/hacker-194/IshAstra/security/advisories/new), never a public issue |

When you report a problem, include the version, how you installed it, the output of `npm run preflight`, the steps and the exact message. Remove keys, customer host names and other confidential data first. → [docs/SUPPORT.md](docs/SUPPORT.md)

## Roadmap

Product priority, in order. A later item does not ship ahead of an earlier one.

1. **Independent penetration test and security audit of IshAstra.** Planned for 30 April 2027.
2. **Reviewed Nepali translation of the complete dashboard.** No date yet.

Tell us what you need in an [issue](https://github.com/hacker-194/IshAstra/issues). The full list is in [docs/ROADMAP.md](docs/ROADMAP.md).

## Disclaimer

Do not use this project on any system or network without explicit written authorization from the system owner. Unauthorized access to computer systems is illegal. You are solely responsible for your actions. The authors and contributors assume no liability for misuse.

A scope document or testing permit is a technical control. It is not legal authority if the asset owner did not give consent. Read [docs/ACCEPTABLE_USE.md](docs/ACCEPTABLE_USE.md) and [docs/CLAIMS.md](docs/CLAIMS.md) before you test a real system or share a report.

## License

[GNU Affero General Public License 3.0](LICENSE), except for the folder `ee/`: [PolyForm Small Business License 1.0.0](ee/LICENSE).

In short, and without replacing the license: everybody may use, change and pass on IshAstra, also commercially. Whoever changes it and passes it on, or lets others use it over a network, must offer them the changed source code under the same license. If your company cannot do that, [ask for a commercial license](docs/SUPPORT.md#enterprise).

Versions published under the Apache License 2.0 before stay available under it.

## Acknowledgements

Thanks to the maintainers and contributors of the projects IshAstra builds on. Upstream licenses and attribution notices remain applicable; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

| Project | Role in IshAstra |
|---|---|
| [Node.js](https://nodejs.org/) and [Express](https://expressjs.com/) | Runtime and HTTP server |
| [PostgreSQL](https://www.postgresql.org/) and [Drizzle ORM](https://orm.drizzle.team/) | Database and schema |
| [Firebase Admin SDK](https://firebase.google.com/) | Google sign-in |
| [Caddy](https://caddyserver.com/) | HTTPS proxy in the Compose stack |
| [`nmap`](https://nmap.org/), [`nuclei`](https://github.com/projectdiscovery/nuclei), [`nikto`](https://github.com/sullo/nikto), [`sqlmap`](https://sqlmap.org/) | Optional external scanners |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), [crAPI](https://github.com/OWASP/crAPI), [DVWA](https://github.com/digininja/DVWA), [WebGoat](https://github.com/WebGoat/WebGoat) | Practice targets for trying IshAstra |
