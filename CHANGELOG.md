# Changelog

## Unreleased

### Before you upgrade from 4.0.2

- Make a backup and copy it to another host. One migration removes stored integration tokens and settings that nothing used. Another marks open findings that earlier versions recorded without having observed anything as false positives. This cannot be undone without the backup.
- Docker Compose 2.24.4 or newer is needed. The container now applies migrations itself at every start.
- Run `npm run preflight`, or `docker compose exec ishastra node scripts/preflight.mjs` with Docker: the image no longer contains `npm`. It checks settings that earlier versions accepted silently, such as an expired scope file.
- Review the API keys under **Settings**. Keys never expired, and earlier versions did not say so.
- Scripts that change a scope (`POST /api/scope`) or decide an approval must send the header `X-MFA-Code` when the workspace has a second factor. With `ISHASTRA_REQUIRE_MFA=1` these actions are refused until it has one.
- The first start encrypts the secrets of the second factor. 4.0.2 cannot read them any more, so update all servers of one database together, and go back only with the backup.
- `ISHASTRA_AUDIT_HMAC_KEY` must stay the same. With another key the server refuses to work on an existing audit log.
- Control bundles signed before still verify, with a note that the wording of the controls has changed since. Trust Passports keep the old tier name in their token until they are refreshed.
- Findings imported from Nuclei, ZAP or SARIF files get a more precise identity. The first import of the same file creates new entries once.
- Scripts that send `outcome: "verified_fixed"` to `/api/findings/:id/retest` must send no outcome, so that IshAstra checks, or `reported_fixed`.

### Added

- The dashboard shows what is missing before a scan is possible: second factor, written permission, approval. **New Assessment** leads there as long as every scan would be refused.
- The page **Customer Approvals**: request, give, refuse and revoke an approval, and prove with a DNS record who controls a domain.
- Supabase can be the database: [DEPLOYMENT.md](DEPLOYMENT.md#supabase-as-the-database). Migrations and restores close the tables to its public API.
- `scripts/load-test.mjs` measures how fast an installation answers when many people work at once.
- Proof of fix: IshAstra repeats the check that found a problem and signs the result. Anybody can check the proof on `/verify` or offline with the public key.
- A logo: a shield for the written scope, an arrowhead (*astra*) inside it, and a check mark for the proven fix. It is on the dashboard, the page `/verify` and the report. The files are in `docs/brand/`.
- NRB CRG 2023 §§140 and 143 (validation after a fix) as a regulatory control.
- An image with `nmap`, `nuclei`, `nikto` and `sqlmap` in fixed versions, built with `ISHASTRA_EXTERNAL_SCANNERS=1`.
- A private image to download instead of building one: [DEPLOYMENT.md](DEPLOYMENT.md#published-image). With Docker, `firebase-config.json` is now read from the project folder, so a change needs no new image.
- Ten built-in checks that run inside the scope.
- Assessments in the background that survive a restart and can be cancelled.
- Import of Nuclei, ZAP and SARIF results.
- Regulatory controls for NRB CRG 2023 and NTA Byelaw 2077 with signed bundles, a time-limited link for auditors, drift alerts and incident report drafts.
- A signed executive report.
- The command line tool `ishastra` and `npm run preflight`.
- Dialog for the second factor. A workspace that has set it up is asked for a code, also when the platform does not require it.
- `PATCH /api/tenants/:id` to change the plan of a workspace or suspend it.
- Customer approvals tied to the exact scope, and an independent approver, enforced when switched on.
- `ishastra verify-bundle` checks a proof of fix, an evidence bundle and a control bundle offline.
- `SQL_SSL` for databases on another host, and separate database users for migrations and for the application.
- A CI gate result `inconclusive` (exit code 2) when the target could not be checked.

### Changed

- A finding that somebody only reported as fixed no longer counts for a control. A new check must confirm it.
- Each clause was compared with the text of the regulation, and every framework links its source. The report to NTA (clause 53) and the audit by a designated auditor (clause 55) are never shown as proven, because IshAstra cannot see them.
- An evidence bundle names the country of the chosen framework. It used to say Nepal for all of them. An unknown `framework_id` answers 404.
- Incident report drafts have the number `DRAFT-…` instead of `NRB-INC-…`.
- The dashboard was rebuilt. It shows only what the server knows, works on phones and with the keyboard, and has a dark theme.
- The sign-in page has a new design, and a link to the page that checks a proof of fix.
- Reports, controls and passports use only current evidence of the own workspace. An unproven control says what it still needs.
- A Trust Passport separates the controls IshAstra checks itself (scope and a recent assessment) from the controls the organization reports.
- Withdrawing a scope, a policy or an approval stops running scans.
- A scope file that names no usable host, has expired or cannot be read authorizes nothing. An exclusion that cannot be read stops all scans of the workspace until it is corrected.
- Viewer keys cannot change anything. A person who is removed from the allowlist loses access with the next request, and so do the keys of their workspace.
- Requests are refused with a clear message instead of being changed silently: unknown plans, statuses and profiles, invalid ports, passwords in target addresses, too large imports.
- Untrusted certificates are reported as a finding, and incomplete scans as incomplete.
- Automatic scans of all targets are off until an administrator switches them on.
- The server stops with exit code 1 after an unexpected error instead of continuing.
- Backups carry a checksum. A restore refuses a damaged file and PostgreSQL tools of another major version.

### Removed

- `ISHASTRA_AUDIT_FAILURE_MODE`, a test switch that made the audit log fail. The test now uses a database that really refuses the entry.
- The mappings to the Nepali cyber security policy, Vietnamese law and India's DPDP rules, and the sandbox pack: their clauses were not taken from an original text. Also the rating word in `/api/posture`.
- Organizations and teams, the Integrations page, retest credits, and the routes `/api/assessments`, `/remediation`, `/api/evidence/verify/offline` and `/auth/logout`.
- `scripts/egress-firewall.sh`. If you had applied it, remove its rules:
  `iptables -D OUTPUT -m owner --uid-owner 1000 -j ISHASTRA_EGRESS; iptables -F ISHASTRA_EGRESS; iptables -X ISHASTRA_EGRESS`
- The compliance self-check endpoint `/api/compliance/verify` and the local pilot-flow demo script.
- The setting `GOOGLE_APPLICATION_CREDENTIALS`. Google sign-in needs no service account.
- Example scopes and profiles. [`scope.example.json`](scope.example.json) is the template.

### Fixed

- nuclei, nikto and sqlmap never started unless local targets were allowed, which they are not in production: the network guard refused the scan proxy its own address. The report showed them as blocked.
- The page stayed empty when Google's servers for fonts or sign-in did not answer. It now appears without them after 3 seconds at the latest, says so, and adds Google sign-in when it arrives.
- Nikto sends a few requests without the port of the site. They went to port 80, so the report of one site could list problems of another site on the same host. They now go to the scanned site.
- When the target URL has no query parameters, sqlmap has nothing to test. The report counted it as done. It is now listed as skipped, and the scan as partial.
- sqlmap gave up on a parameter after a first quick look, and the report still said that it was tested at level 1. It now runs all tests of that level, about 90 requests for each parameter.
- When the robot check of a website (Vercel, Cloudflare, AWS WAF) started in the middle of a scan, its pages counted as answers of the site. A scan could report "0 found", and **Check the fix** could confirm a fix, without having seen the site. Such a check is now incomplete, and the finding stays open.
- The score in the executive report could be 100 with an open medium finding, because the second factor and the audit log added points. Now only open findings count.
- On a connection that loses packets, such as a busy Wi-Fi, many scans ended as partial. A scan now looks up each name once instead of for every request, and asks again when half of the time limit is over without an answer. The time limits are the same.
- Without a database, the server accepted a queue file in the shared temporary folder from any user of the computer, with the scopes in it. It now accepts only a file that nobody else can write.
- A proof of fix names the scope also when a policy or a customer's approval limited the scan.
- The score of the executive report agrees with the rating beside it: at most 49 with an open critical finding, and at most 69 with an open high one. Scores of earlier reports may be higher.
- The message after **Check the fix** is green only when this problem is gone, not when another one is.
- Any number of external scanners could run at once and use up the memory of the server. Now two run at a time and the others wait.
- A release that was started by hand could replace the files of a published version with the newest code of `main`. It now publishes the chosen tag only, after all tests have passed, the database tests included.
- Without Docker, `NODE_EXTRA_CA_CERTS` in `.env` had no effect, so a database with a private certificate, such as Supabase, was refused.
- `nuclei`, `nikto` and `sqlmap` called a scan complete although the site was down or had begun to refuse them. IshAstra now compares the page before and after and counts the lost requests. Such a scan is `unreachable` or `incomplete` and cannot confirm a repair.
- `nikto` listed files that do not exist on sites that answer every address with the same page. These items are dropped.
- Several people behind one address who watched a scan could lock each other out. The strict limit now counts only actions such as starting a scan.
- `verify-bundle` called a genuine proof invalid when the value after `--public-key` was not a key. It now says that the key is wrong.
- The container image no longer contains `npm` and `yarn`, which had known weaknesses, and takes the newest fixes of its system packages.
- The secret of the second factor was stored without encryption, and a code could be used again for up to 90 seconds.
- The scope could be changed and an approval given without the second factor.
- A DNS record that had expired still proved a domain, and a failed check did not say why.
- A second factor could be replaced or switched off with only an API key.
- Redirects and names with several addresses could lead a scan out of its scope.
- External scanners could send requests such as `PUT` and `DELETE` to HTTPS sites, whatever the customer had approved.
- Checks of external scanners for path traversal did not reach the target as written, because the proxy tidied their paths.
- A target that answered an external scanner with a malformed status line could stop the server.
- External scanners received the server's environment with all of its secrets.
- With several servers, a key revoked on one could still be used on another.
- Audit entries and records could be lost when the database was briefly unreachable or two servers wrote at the same time.
- Resolved findings that appear again are opened again.
- Bikram Sambat dates follow the published Nepali calendar from 2070 to 2083 BS instead of an approximation. Dates outside that range show no Nepali date.
- The public HTTPS stack published port 443 twice and did not start.

## 4.0.2 (2026-12-18)

- First public beta: scope gate, hash-chained audit log, signed evidence bundles, Trust Passports, testing permits and compliance mapping.
