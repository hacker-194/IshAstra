# The ecosystem: what other tools do, and how to use them here

IshAstra does not try to replace the scanners a team already trusts. It sits in
front of them: the Scope Gate decides whether a target may be touched, adapters
run the scan, findings are normalized, and the evidence is signed. This page
records how the neighbours work and where the boundary is, so nobody duplicates
a capability by accident.

## The categories

| Layer | Question it answers | Representative tools |
| :---- | :------------------ | :------------------- |
| **SAST** | Is this source code unsafe? | Semgrep, CodeQL, Bandit |
| **SCA** | Is a dependency or image vulnerable? | Trivy, OSV-Scanner |
| **DAST** | Does the running application behave insecurely? | OWASP ZAP, nuclei, Burp |
| **Network** | Which hosts and services are exposed and vulnerable? | nmap, OpenVAS/Greenbone, nikto |
| **Management** | Who owns this finding, and is it fixed? | DefectDojo, IshAstra |
| **Authorization and evidence** | Am I allowed to run this, and can I prove what ran? | Burp/Tenable scope controls; **IshAstra** default-deny gate + signed bundle |

IshAstra is DAST and management, with an authorization layer in front. It is
not a SAST or SCA engine; import those results instead.

## How the neighbours actually work

### nuclei (ProjectDiscovery)

A Go engine (MIT) that reads YAML templates. A template declares a protocol
block (HTTP, DNS, TCP, SSL, WHOIS, JavaScript, code), the request to send, and
matchers/extractors to decide whether something was found. Templates are parsed
and compiled into executors, cached in memory, and run in parallel with request
clustering for speed.

- **Strong:** the template DSL and its community library; anyone can add a check
  in minutes, and CI integration is first class.
- **Free/paid line:** the engine is MIT and fully usable. The paid products are
  the hosted platform (team dashboards, scheduling, reporting), not the scanner.
- **Where IshAstra adds value:** nuclei has target/template controls, but it
  does not provide IshAstra's signed engagement scope, job evidence and offline
  verification bundle. IshAstra's scope checks and audit features can constrain
  and record supported assessment flows. PostgreSQL workers issue job-bound
  gateway capability tokens for Nuclei and external-tool traffic; Compose does
  not provide per-assessment container isolation.

### OWASP ZAP

A Java (Apache-2.0) intercepting proxy with passive rules (inspect traffic) and
active rules (send attack payloads). Usable as a desktop app, a daemon, or via
its API, which makes it the default free DAST for CI.

- **Free/paid line:** none for the core; the project is sponsored, not gated.
- **Where IshAstra adds value:** ZAP has context and scope controls. Those
  controls are not a signed engagement record or IshAstra evidence bundle.
  ZAP's JSON/XML reports can be imported, or run ZAP separately and import.

### OpenVAS / Greenbone Community Edition

A multi-service stack: `gvmd` (manager), `ospd-openvas` plus the scanner, a
feed of Vulnerability Tests, and a web UI. Authenticated scans log into hosts
over SSH/SMB for local package checks.

- **Free/paid line:** the code is free (GPL family), but the **feed** is where
  the split is: the Community Feed is free and smaller; the Enterprise Feed
  carries the full test set. The documented minimum is 2 CPU / 4 GB / 20 GB,
  and Greenbone describes the Compose install as for evaluation rather than
  production.
- **Where IshAstra adds value:** OpenVAS is heavy to operate for a small team
  and does not provide IshAstra's signed-scope evidence format. For a small
  team, `nmap` through IshAstra plus nuclei templates covers the common network
  surface with less machinery.

### Trivy

A Go (Apache-2.0) scanner for containers, filesystems, IaC and secrets. It reads
OS and language package inventories and matches them against vulnerability
databases; it does not send attack traffic.

- **Free/paid line:** none; fully open source.
- **Use with IshAstra:** Trivy emits SARIF. `ishastra import-sarif` brings those
  results into the same finding lifecycle, dedupe and evidence bundle as an
  active scan.

### Semgrep Community Edition

A pattern-based SAST engine. Rules look like the code they match, which is why
custom rules take minutes instead of a parser project. The engine is LGPL-2.1;
the rules carry their own licence, and the managed platform is the commercial
product.

- **Free/paid line:** the CE engine is free; cross-file/taint depth, SCA,
  secrets and PR comments are in the paid platform.
- **Use with IshAstra:** SARIF import. Keep SAST in CI where it belongs; keep
  DAST and authorization in IshAstra.

### DefectDojo

A vulnerability management system: it ingests scanner output, deduplicates,
tracks ownership and status, and reports metrics. It is the closest neighbour to
IshAstra's findings engine, and the honest comparison is that DefectDojo is
deeper on management workflows while IshAstra adds default-deny authorization
and signed evidence before and after supported scans.

## Combining them

```bash
# Run only against an explicitly authorized target. Review the production
# egress limitations before enabling external tools.
ishastra assess run --target https://staging.example.com --profile web-deep

# Bring in what other tools already found
ishastra import-sarif  trivy.sarif   --tenant acme
ishastra import-sarif  semgrep.sarif --tenant acme
ishastra import-zap    zap.json      --tenant acme
ishastra import-nuclei nuclei.jsonl  --tenant acme
```

Every imported finding lands in the same lifecycle (`new → triaged →
in_progress → fix_verified → closed`), the same dedupe key, and the same signed
evidence bundle. That is the point: one authorization story and one evidence
trail across tools that know nothing about each other.

## What IshAstra deliberately does not do

- **Static analysis** of source code. Use Semgrep or CodeQL.
- **Dependency and image CVE matching.** Use Trivy or OSV-Scanner.
- **Exploitation frameworks.** SQLMap and nuclei templates are run as checks,
  not as an exploitation platform.
- **Hosted multi-tenant SaaS.** The organization workspace shares assessments
  inside one deployment; it is not a billing or isolation boundary for
  untrusted customers.

## Choosing

| If you need… | Use |
| :----------- | :-- |
| Proof that a scan was authorized, and evidence an auditor can verify | IshAstra |
| The widest possible template coverage for web checks | nuclei (optionally via IshAstra) |
| Deep static analysis in CI on every pull request | Semgrep CE or CodeQL |
| Container and dependency CVEs | Trivy |
| Long-running network vulnerability management with authenticated checks | OpenVAS / Greenbone |
| Triage and metrics across many scanners | DefectDojo, or IshAstra's finding lifecycle for a smaller team |

*Facts on licensing and architecture above reflect each project's public
documentation as of December 2026. Check the upstream licence before relying on
it commercially; projects change their terms.*
