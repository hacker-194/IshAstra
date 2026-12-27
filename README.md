<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
    <img src="docs/brand/logo.svg" alt="IshAstra" height="64">
  </picture>
</h1>

IshAstra runs security assessments against systems you are authorized to test, and proves which problems are really fixed.

Regulators ask for more than a report. Nepal Rastra Bank wants a validation after the fix (Cyber Resilience Guidelines 2023, §§140 and 143), and the Nepal Telecommunications Authority wants vulnerabilities rectified (Byelaw 2077, clauses 54 and 56). Often a vendor runs the system and only writes "fixed" in an e-mail. IshAstra runs the same check again and issues a signed proof that the bank, the vendor, the auditor and the regulator can each check alone.

- Nothing is scanned without a written scope: hosts, ports, exclusions and an end date.
- Ten built-in checks look at headers, exposed files, API descriptions, access control, cookies, open ports and more. They do not change data on the target. `nmap`, `nuclei`, `nikto` and `sqlmap` can be [built in](DEPLOYMENT.md#external-scanners).
- A finding counts as fixed only when a new check no longer finds it. Anybody can check the signed proof of fix on the page `/verify`, or offline with the public key, without an account.
- Findings are deduplicated, tracked until they are fixed and exported as SARIF. Results of Nuclei, ZAP and SARIF tools can be imported.
- Evidence bundles and reports are signed. In the audit log every entry seals the one before it.
- The compliance mapping shows which evidence you have for clauses of the NRB Cyber Resilience Guidelines 2023, the NTA Byelaw 2077 and ten other regulations and standards, each with a link to its source. This is information for your compliance officer, not a certificate.
- Vendors can hand out a signed summary of their security practice (Trust Passport), and testers get time-limited permits.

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

1. **Scope**: enter a public website that you own or may test. [`scope.example.json`](scope.example.json) is a template.
2. **Assessments**: start one. It takes a few seconds.
3. **Findings**: fix one of the problems on your website, then select **Check the fix**. When it is gone, download the proof.
4. Open <http://127.0.0.1:3000/verify> and check the file.

## Validation targets

| Target | What to validate in IshAstra |
|---|---|
| OWASP Juice Shop | Web application security assessment |
| crAPI | API security assessment |
| DVWA | Common web vulnerabilities |
| WebGoat | Authentication and authorization weaknesses |
| HackerOne public programs | Real-world authorized assessment workflows |

## Install

You need Docker with Compose 2.24.4 or newer.

1. Create the settings file and fill in random secrets:

   ```bash
   cp .env.example .env
   chmod 600 .env
   for name in ISHASTRA_API_KEY ISHASTRA_AUDIT_HMAC_KEY ISHASTRA_BUNDLE_SECRET ISHASTRA_PASSPORT_SECRET SQL_PASSWORD; do
     sed -i "s/^$name=.*/$name=$(openssl rand -hex 32)/" .env
   done
   ```

2. Set `ISHASTRA_ALLOWED_DOMAINS` or `ISHASTRA_ALLOWED_EMAILS` in `.env`: who may sign in with Google.

3. Start the database, the application and the HTTPS proxy:

   ```bash
   docker compose up -d --build
   curl -fsS http://127.0.0.1:3000/api/ready
   ```

4. Open <https://localhost> (the browser warns about the local certificate) or <http://127.0.0.1:3000>, and sign in with the value of `ISHASTRA_API_KEY`.

5. Record a scope on the **Scope** page. Then start the first assessment.

[DEPLOYMENT.md](DEPLOYMENT.md) covers a public server with a real certificate, Google sign-in, backups, upgrades and the go-live checklist.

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
| [docs/legal/privacy.md](docs/legal/privacy.md) | Which data the server holds |

## License

[Apache License 2.0](LICENSE)
