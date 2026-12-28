<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
    <img src="docs/brand/logo.svg" alt="IshAstra" height="64">
  </picture>
</h1>

IshAstra runs security assessments against systems you are authorized to test, and proves which problems are really fixed.

Regulators ask for more than a report. Nepal Rastra Bank wants a validation after the fix (Cyber Resilience Guidelines 2023, §§140 and 143), and the Nepal Telecommunications Authority wants vulnerabilities rectified (Byelaw 2077, clauses 54 and 56). Often a vendor runs the system and only writes "fixed" in an e-mail. IshAstra runs the same check again and issues a signed proof that the bank, the vendor, the auditor and the regulator can each check alone.

- Nothing is scanned without a written scope: hosts, public IP ranges (CIDR), ports, exclusions and, if you set one, an end date.
- Twelve built-in checks look at headers, exposed files, API descriptions, access control, cookies, open ports, JSON Web Tokens, a security.txt disclosure contact and more. They do not change data on the target. `nmap`, `nuclei`, `nikto` and `sqlmap` can be [built in](DEPLOYMENT.md#external-scanners).
- A finding counts as fixed only when a new check no longer finds it. Anybody can check the signed proof of fix on the page `/verify`, or offline with the public key, without an account. The page checks reports too.
- Findings are deduplicated, tracked until they are fixed and exported as SARIF. Results of Nuclei, ZAP and SARIF tools can be imported.
- Every check states how to fix the problem. The Findings page shows the advice and exports a **Remediation brief** in Markdown with owners, due dates and the authorization reference of the scope.
- Evidence bundles and reports are signed. In the audit log every entry seals the one before it.
- The compliance mapping shows which evidence you have for clauses of the NRB Cyber Resilience Guidelines 2023, the NTA Byelaw 2077 and ten other regulations and standards, each with a link to its source. This is information for your compliance officer, not a certificate.
- Vendors can hand out a signed summary of their security practice (Trust Passport).

The dashboard is in English, with menus in Nepali as well. Everything it does is also available through the HTTP API.

> IshAstra is beta software and has not been audited by a third party. [CLAIMS.md](CLAIMS.md) lists what it proves and what it does not.

## Try it

You need Node.js 22 or newer. You need no database or account.

```bash
git clone https://github.com/hacker-194/IshAstra.git
cd IshAstra
npm ci
npm run dev
```

Open <http://127.0.0.1:3000>. Data is kept in memory and is gone when you stop it.

1. **Scope**: enter a public website that you own or may test. Private addresses such as `192.168.1.10` are refused. [`scope.example.json`](scope.example.json) is a template.
2. **Assessments**: start one. It takes a few seconds.
3. **Findings**: fix one of the problems on your website, then select **Check the fix**. When it is gone, download the proof.
4. Open <http://127.0.0.1:3000/verify> and check the file.

### Practice targets

These programs are made for practice. Run one on your own computer, and start IshAstra with `ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE=1 npm run dev`, so that it may scan `127.0.0.1`.

| Target | What you can try |
|---|---|
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | A modern web application |
| [OWASP crAPI](https://github.com/OWASP/crAPI) | An API with several services |
| [DVWA](https://github.com/digininja/DVWA) | A classic PHP application |
| [OWASP WebGoat](https://github.com/WebGoat/WebGoat) | An application behind a sign-in |

IshAstra looks at what is reachable without signing in, so it finds only a part of their weaknesses. On real websites test only what you own, or a public bug bounty program whose rules allow automated scanning.

## Install

You need Docker with Compose 2.24.4 or newer.

```bash
git clone https://github.com/hacker-194/IshAstra.git
cd IshAstra
scripts/setup.sh you@example.com
```

This writes the settings with new secrets to `.env`, starts the database, the application and an HTTPS proxy, and shows how to sign in. Then open <http://localhost:3000>, record a scope on the **Scope** page and start the first assessment.

[DEPLOYMENT.md](DEPLOYMENT.md) covers a public server with a real certificate, Google sign-in, backups, upgrades and the go-live checklist.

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
| Price | Free | Free for companies with fewer than 100 people and less than 1 million USD revenue a year (2019 value, see the license). Others [buy a license](SUPPORT.md#enterprise). |

The enterprise functions are off until you set `ISHASTRA_ENTERPRISE=1`. Without the folder `ee/` everything else works the same.

## Documentation

| Document | Content |
|---|---|
| [DEPLOYMENT.md](DEPLOYMENT.md) | Installing, operating, backing up, upgrading |
| [ARCHITECTURE.md](ARCHITECTURE.md) | How it works, roles, API, limits |
| [CLAIMS.md](CLAIMS.md) | What IshAstra proves and what it does not |
| [SECURITY.md](SECURITY.md) | Reporting a vulnerability |
| [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md) | You need the owner's permission for every target |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development and pull requests |
| [CHANGELOG.md](CHANGELOG.md) | Changes, and what to do when you upgrade |
| [SUPPORT.md](SUPPORT.md) | Where to ask |
| [GOVERNANCE.md](GOVERNANCE.md) | Maintainer, releases and decision rules |
| [ROADMAP.md](ROADMAP.md) | What is planned next |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | Licenses of third-party components |
| [docs/legal/privacy.md](docs/legal/privacy.md) | Which data the server holds |

## License

[GNU Affero General Public License 3.0](LICENSE), except for the folder `ee/`: [PolyForm Small Business License 1.0.0](ee/LICENSE).

In short, and without replacing the license: everybody may use, change and pass on IshAstra, also commercially. Whoever changes it and passes it on, or lets others use it over a network, must offer them the changed source code under the same license. If your company cannot do that, [ask for a commercial license](SUPPORT.md#enterprise).

Versions published under the Apache License 2.0 before stay available under it.
