# Changelog

## Unreleased

### Added

- A scheduled scan that finds something now tells a person. When a scheduled run finds problems — the first time, or when the count changes from the last run — IshAstra posts a short alert to the ops webhook (`ISHASTRA_ERROR_WEBHOOK_URL`), using the same sender that already sends server errors: it checks the address, connects only to the checked address, waits at most 4 seconds, and hides secrets. The run summary records whether the alert was delivered. Before, the results of a nightly scan only sat in the workspace and nobody was told.

### Changed

- The Active Injection Probe now fills in a search or lookup form the way a browser does — its other fields and its submit button — so a form whose handler runs only on a full submit is reached and its one field is tested. It never submits a form that could change data (a password field, or a field or button that says change, delete, log in, and so on). Before, it sent one field at a time, so many real forms ran no query.
- The crawler reads `robots.txt` (without the sign-in, because it is public) and checks the folders it names, and it now recognises a Node "serve-index" directory listing, not only an Apache or nginx "Index of /". Open folders that nothing links to are found more often.
- The Two-Account Access Check now also compares a record that sits beside the list (`/orders/all` then `/orders/{id}`), not only below it, and when the target itself is a JSON list of the records it no longer treats that list as boilerplate to ignore. Both are common API shapes.
- The message when a sign-in could not be compared now explains the single-page-app case and which address to point the assessment at instead.
- The container image and CI use Node.js 24, because support for Node.js 22 ends on 30 April 2027. Without Docker, Node.js 22 still works.
- **Run now** under **Scheduled Scans** answers as soon as the scans are started, and gives the reason when one was refused. Before, it waited until the last scan had ended, which a proxy in front of IshAstra could cut off. Scripts get the same answer from `POST /api/schedules/run` with `{"async": true}`; without it the request waits as before.
- New setting `ISHASTRA_HOST` for installations without Docker: the address the server listens on. With `127.0.0.1` only a proxy on the same computer reaches it. Without the setting it listens on every address as before, where somebody can get past the proxy, its HTTPS and the rate limits. The server and `preflight` now warn about that.
- The forms for a scope and a policy say that `*.example.com` covers every name below `example.com` but not `example.com` itself, and that an excluded name excludes only itself.
- The borders of fields are easier to see in the dark theme, and **How to fix** is easier to tap on a phone.
- The MCP server tells the AI client how to start a scan without waiting for it. Many clients wait only one minute for an answer.

### Fixed

- The number of entries in the audit log stopped at 5,000 in the signed evidence pack of a framework, in `GET /api/audit/verify` and in `GET /api/overview`. The log itself was complete.
- With some 200,000 entries in the audit log, `/api/ready` needed more than 5 seconds once a minute, so Docker or a load balancer could take the server for broken. It now answers within about 2 seconds with the result of the last check, and a long log is checked less often.
- A scope with a private address in an unusual spelling, such as `0x7f.1` or `10.1`, was saved although IshAstra never scans it. It is now refused with a message, like `10.0.0.1`.
- **Check the fix** said only "Unknown policy" when the policy of the first scan had been deleted. It now says what helps.
- The MCP server said only "fetch failed" when IshAstra did not answer. It now gives the reason, and says that a scan that was started goes on.
- Checks on the page could show a wrong result: after a valid control bundle, a changed one left **Valid** on the page, and `/verify` called a good proof **Not valid** when the server had only refused too many requests. The old result now disappears first, and **Not checked** means that nothing was checked.
- The forms that check a testing permit or a Trust Passport said only "Request failed (400)" for a token that is not valid. They now give the reason, for example that the permit was revoked.
- `scripts/setup.sh` creates the folder `secrets`. Before, Docker created it, and only root could put files into it.

## 1.0.0 (2027-01-02)

### Before you upgrade

- The default profile is now `full` instead of `quick-evidence`. Instead of about 15 requests it sends about 65, and 15 to 20 more for each of up to 15 parameters, which it tests for injection with harmless values. Scripts that should stay as they were must send `"profile": "quick-evidence"`. A saved schedule keeps its profile.
- With `ISHASTRA_REQUIRE_INDEPENDENT_APPROVER=1`, the default of Docker Compose, marking a finding as false positive or accepted risk needs a second person. Scripts that read `updated` from `POST /api/findings/bulk` find the others in `waiting`.
- Everybody sets up their own second factor under **Settings**. The one that a workspace shared until now opens nothing any more, but the workspace stays protected: approvers and administrators cannot change the scope, decide approvals or manage keys until they have their own. 5.0.0 does not know these second factors: update all servers of one database together, and go back only with the backup.
- An API key can get a second factor only in its first seven days. Make new keys for people who do these actions with an older one.
- People who use Google sign in again after 12 hours. Check the clock of the server: when it is wrong by minutes, Google sign-ins are refused.
- Give the application a database user of its own. Without it everything works as before, and `preflight` warns. See **Two database users** in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#without-docker).

### Added

- The profile `full` runs every built-in web and API check.
- **Two-Account Access Check**: with the sign-ins of two accounts (`auth_headers` and `second_auth_headers`, or two fields under **New Assessment**) a scan finds records that one account can read although they belong to the other.
- Each approver and administrator has their own second factor, and administrators can reset a lost one under **Settings**. A key that a person makes needs the codes of that person.
- When a profile does not test for injection or access control, the result of the assessment and of the CI gate says so. The report shows how many targets were tested for each.
- `api-deep` and `api-full` also look for public secrets.

### Changed

- The check for open admin pages and APIs knows more addresses and also tries those that it finds in pages, scripts and the OpenAPI document. It ignores an API that gives every address the same answer.
- The redirect check tests the parameters of links on the page, not only the start page.
- **A fix that only hides a problem no longer gets a proof so easily.** Where a check found a problem, it now also sends other test values, for example a tag without an end, a quote that ends an attribute, a path without `../`, another separator of a shell or another spelling of an address. When a firewall refuses them, or the website still fails on them, the result is **Not decided** and names the reason.
- A problem that a check cannot decide no longer keeps the fixed problems of the same check without a proof.
- The injection check also finds SQL injection when the website hides the error of its database, and cross-site scripting in attributes and scripts. The CORS check also finds rules that accept every name that contains the name of the website or ends with it.
- One person proposes to close a finding without a fix, and an approver who is somebody else confirms it. This also applies to expert reviews.
- An administrator who switches off their own second factor no longer ends the requirement for all workspaces. It is ended only under **Settings**, **Platform**.
- With Docker Compose, all scans run in the container `scanner`. It has none of the secrets and cannot reach PostgreSQL, so a hostile site that breaks into a scanner finds neither. Without Docker, `ishastra scanner` starts it as a user of its own, and `preflight` warns when scans still run inside the server.
- With Docker Compose, a separate container applies the migrations. The application no longer needs the password of the database owner, and its own user cannot change or delete entries of the audit log.
- An account that is disabled in Firebase is refused after at most ten minutes instead of an hour. A browser no longer stays signed in for ever, which it did even when a company had suspended the Google account.
- Error alerts go only to the address of the webhook that was checked, never to one from a second DNS answer. When the DNS does not answer, the alert is not sent, and the log says so.
- The images of PostgreSQL and Caddy are fixed by their digest, and Dependabot proposes updates.
- `ISHASTRA_RATE_LIMIT_DISABLED=1` is ignored in production.

## 5.0.0 (2027-01-01)

### Before you upgrade from 4.0.2

- If you use testing permits, independent reviews, evidence packs for a complete framework, or create workspaces for others, set `ISHASTRA_ENTERPRISE=1`. Without it they are hidden; your records stay in the database. See **Editions** below.
- Make a backup and copy it to another host. One migration removes stored integration tokens and settings that nothing used. Another marks open findings that earlier versions recorded without having observed anything as false positives. This cannot be undone without the backup.
- Docker Compose 2.24.4 or newer is needed. The container now applies migrations itself at every start.
- Run `npm run preflight`, or `docker compose exec ishastra node scripts/preflight.mjs` with Docker: the image no longer contains `npm`. It checks settings that earlier versions accepted silently, such as an expired scope file.
- `docker-compose.production.yml` now starts a daily backup by itself. If you already have one in cron, remove one of the two. The files stay in the volume of that server, so keep copying them to another host.
- Review the API keys under **Settings**. Keys never expired, and earlier versions did not say so.
- Scripts that change a scope (`POST /api/scope`) or decide an approval must send the header `X-MFA-Code` when the workspace has a second factor. With `ISHASTRA_REQUIRE_MFA=1` these actions are refused until it has one.
- The first start encrypts the secrets of the second factor. 4.0.2 cannot read them any more, so update all servers of one database together, and go back only with the backup.
- `ISHASTRA_AUDIT_HMAC_KEY` must stay the same. With another key the server refuses to work on an existing audit log.
- The audit log now has a signed end. It protects the entries from the first one that the new version writes. If you follow the steps for a lost audit key, use the current ones in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#lost-audit-key): they have one more line.
- Control bundles signed before still verify, with a note that the wording of the controls has changed since. Trust Passports keep the old tier name in their token until they are refreshed.
- The score of the executive report can drop. A problem that somebody only marked as resolved counts as open until a new check confirms the fix. Select **Check the fix** for these findings.
- Auditor links can only be issued by somebody who may manage API keys (approver or administrator), with the second factor where it is required.
- A scope with a private address (`10.x`, `192.168.x`, `localhost`, `*.internal`) is refused when it is saved. IshAstra never scanned them. Remove them from the scope before you save it again.
- Findings imported from Nuclei, ZAP or SARIF files get a more precise identity. The first import of the same file creates new entries once.
- Scripts that send `outcome: "verified_fixed"` to `/api/findings/:id/retest` must send no outcome, so that IshAstra checks, or `reported_fixed`.
- The Docker Compose defaults now require a second factor, a recorded customer approval and an independent approver. Set up the second factor first, or set `ISHASTRA_REQUIRE_MFA`, `ISHASTRA_REQUIRE_APPROVAL` and `ISHASTRA_REQUIRE_INDEPENDENT_APPROVER` to `0` in `.env`.
- Scripts that read the list of `GET /api/assess` from `jobs` must read `items`.

### Editions

- IshAstra is now licensed under the GNU Affero General Public License 3.0 instead of the Apache License 2.0. It stays open source. New: whoever changes it and lets others use it over a network must offer them the changed source code. Versions published before keep the Apache License.
- Testing permits, independent reviews, evidence packs for a complete framework and creating workspaces for other organizations are now in the folder `ee/` under the [PolyForm Small Business License](ee/LICENSE): free for companies with fewer than 100 people and less than 1 million USD revenue a year, paid for larger ones.
- `scripts/setup.sh` installs everything with one command.
- The dashboard and the page `/verify` link to the source code.
- The published image contains `nuclei`, but no longer `nmap`, `nikto` and `sqlmap`, because their licenses limit passing them on. An image that you build yourself can still have all four.
- Firebase accounts that do not come from Google can no longer sign in.

### Added

- `ISHASTRA_KEEP_ASSESSMENTS_DAYS` removes finished assessments after a number of days, so that the memory of the server does not fill up. It is off by default. Assessments that a finding, a proof of a fix or an evidence bundle refers to stay, and so does the newest one of each target and profile.
- A new built-in **Public Secret Leak Check** (`ishastra-secrets`) looks at the page and up to 12 linked same-origin scripts for live Stripe payment keys, private keys, AWS keys and GitHub and Slack tokens. It reports the type and place and never stores the value. It is in `web-crawl`, `web-deep`, `web-full` and `cloud-config`.
- Access-control checks now always send requests without sign-in headers, so the word "unauthenticated" stays true when a scan uses sign-in headers. They also probe three common payment API paths: `/api/v1/accounts`, `/api/v1/payments` and `/api/v1/transactions`.
- Two Nepal government frameworks in the compliance mapping: the **National Cyber Security Policy 2080 (2023)** (Action Plan 11.9–11.41) and the **NCSC Cyber Security Advisory for Government Systems** (2081/10/08). Controls that need evidence outside IshAstra, such as the report to the NCSC, say so.
- A new built-in **GraphQL Introspection** check probes common GraphQL paths with a read-only schema query and reports enabled introspection. It is part of the `api-deep` and `api-full` profiles and needs a POST approval when approvals are required.
- `POST /api/assess/batch` and a target-list field in **New Assessment** start one assessment per target, up to 50 at once. Each target passes the scope and approval checks. A refused target is reported and the others continue.
- The **OpenAPI Analyzer** now tests the GET endpoints that the OpenAPI document marks as secured. If one answers HTTP 200 JSON without sign-in, IshAstra reports it. It sends no sign-in headers for this test.
- The **Incidents** page in the dashboard saves a signed incident report draft for a regulator and downloads it as HTML.
- The **Findings** page has an **Import results** dialog for Nuclei, ZAP, SARIF, Nmap and Ghidra output.
- Findings from a Ghidra binary review can be imported as JSON with `format: "ghidra"`. IshAstra does not run Ghidra itself.
- The **Regulatory Controls** page creates a read-only auditor link with an expiry and revokes all links of the workspace.
- Assessments can carry sign-in headers (`auth_headers`, a JSON object) so that the built-in checks see pages behind a login. The dashboard has an optional field in **New Assessment**. The headers are stored encrypted, are never returned, and are reused by **Check the fix**.
- Production start-up now refuses to use the same value for two required secrets. It warns when MFA, customer approval or an independent approver is not required.
- **Structured logs.** With `ISHASTRA_LOG_FORMAT=json` (the Docker Compose default) every log line is one JSON object with level, component and message, and each request gets an access line with method, route, status, duration and request id. Query strings and secrets are left out. `ISHASTRA_LOG_LEVEL` and `ISHASTRA_ACCESS_LOG` tune it. Outside Docker the plain text logs stay the default.
- **Prometheus metrics** at `GET /metrics`: requests and answer times per route, requests in flight, running scans, recorded errors, the PostgreSQL pool, memory and event loop delay. It is off unless `ISHASTRA_METRICS_TOKEN` is set and answers only that bearer token. The Caddy examples answer 404 for it from outside. Production start-up refuses a short metrics token or one that equals another secret.
- `npm run test:coverage` reports line and branch coverage of `lib/`, `routes/`, `src/` and `server.js`, and CI now runs it: the build fails below 85 % of lines or 70 % of branches.
- Remediation brief: the Findings page and `GET /api/remediation-brief` export the open findings, worst first, with owners, due dates, fix guidance and the authorization details of the scope. Findings show their fix advice in the dashboard, the SARIF report carries it in `rules[].help` and the executive report lists it with the scope authorization reference.
- The remediation brief groups findings into **Patterns** — by weakness (CWE), by asset and by recurrence across runs — so a systemic cause stands out.
- Findings that carry a CVSS v3.1 vector (for example from Nuclei) get a computed base score and severity, shown in the remediation brief.
- Anybody who was given an executive report can check it on the page `/verify`, like a proof of fix.
- `DELETE /api/controls/auditor/links` revokes all auditor links of a workspace.
- At most 4 scans of one workspace and 12 of one server run at the same time. The others wait for their turn, and when 100 of a workspace wait, new ones are refused with HTTP 429. These limits are now tunable per host with `ISHASTRA_MAX_SCANS`, `ISHASTRA_MAX_SCANS_PER_WORKSPACE` and `ISHASTRA_MAX_WAITING_PER_WORKSPACE`; lower them on a small machine.
- The dashboard shows what is missing before a scan is possible: second factor, written permission, approval. **New Assessment** leads there as long as every scan would be refused.
- The page **Customer Approvals**: request, give, refuse and revoke an approval, and prove with a DNS record who controls a domain.
- Supabase can be the database: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#supabase-as-the-database). Migrations and restores close the tables to its public API.
- `scripts/load-test.mjs` measures how fast an installation answers when many people work at once.
- The MCP server (`npm run mcp`) adds read-only tools so an AI assistant can read the scope (`get_scope`), check a target before a scan (`check_scope`) and list policies (`list_policies`, `get_policy`), and caps each session's calls and repeats (`ISHASTRA_MCP_MAX_CALLS`, `ISHASTRA_MCP_MAX_REPEAT`) so a runaway agent cannot loop.
- Proof of fix: IshAstra repeats the check that found a problem and signs the result. Anybody can check the proof on `/verify` or offline with the public key.
- A logo: a shield for the written scope, an arrowhead (*astra*) inside it, and a check mark for the proven fix. It is on the dashboard, the page `/verify` and the report. The files are in `docs/brand/`.
- NRB CRG 2023 §§140 and 143 (validation after a fix) as a regulatory control.
- An image with `nmap`, `nuclei`, `nikto` and `sqlmap` in fixed versions, built with `ISHASTRA_EXTERNAL_SCANNERS=1`.
- An image to download instead of building one: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#published-image). With Docker, `firebase-config.json` is now read from the project folder, so a change needs no new image.
- Built-in checks that run inside the scope, including JSON Web Tokens and a security.txt disclosure contact (RFC 9116).
- A scope entry can authorize a public IP range in CIDR form (`203.0.113.0/24`); a range that overlaps a private range, or that is broader than `/16`, is refused.
- Assessments in the background that survive a restart and can be cancelled.
- Import of Nuclei, ZAP and SARIF results.
- Regulatory controls for NRB CRG 2023 and NTA Byelaw 2077 with signed bundles, a time-limited link for auditors, drift alerts and incident report drafts.
- A signed executive report.
- The command line tool `ishastra` and `npm run preflight`.
- Dialog for the second factor. A workspace that has set it up is asked for a code, also when the platform does not require it.
- `PATCH /api/tenants/:id` to change the plan of a workspace or suspend it.
- Several people can share a workspace, each with their own role: **Tenants → People**, or `members` in `PATCH /api/tenants/:id`. Before, everybody who signed in with Google got a separate workspace, so two people of one customer could not approve each other's requests without API keys.
- `DELETE /api/tenants/:id` and **Delete** on the **Tenants** page remove a suspended workspace with all its records and people. The audit log stays.
- `docker-compose.production.yml` makes a backup every day and reports as unhealthy when the newest is too old.
- Customer approvals tied to the exact scope, and an independent approver, enforced when switched on.
- `ishastra verify-bundle` checks a proof of fix, an evidence bundle and a control bundle offline.
- `SQL_SSL` for databases on another host, and separate database users for migrations and for the application.
- A CI gate result `inconclusive` (exit code 2) when the target could not be checked.

### Changed

- The documents are now in `docs/`, for example `docs/DEPLOYMENT.md`. The main folder keeps the README, changelog, licenses, and the contribution and security guides.
- `GET /api/assess` returns the list only as `items`, like the other lists. Before, it sent the same list a second time as `jobs`. Scripts that read `jobs` must read `items`.
- With a pause between requests (`ISHASTRA_SCAN_MIN_INTERVAL_MS`), each built-in check gets more time, so that large checks can finish.
- `server.js` is split: the API routes for the platform, scope, audit log, assessments, schedules, reports, assets, findings, policies and workspaces now live in their own modules in `routes/`. The API and its answers are unchanged.
- An incident without an explicit `routing` value now uses `immediate` routing for critical and high severity, and `monthly` routing for low and medium severity.
- Issuing a testing permit in the enterprise edition now requires the second factor when the workspace has MFA set up or `ISHASTRA_REQUIRE_MFA=1` is set, like scope changes and approval decisions.
- The Docker Compose defaults now require MFA, customer approval and an independent approver. Set them to `0` in `.env` to turn them off.
- `ISHASTRA_TRUST_PROXY` sets how many reverse proxies IshAstra trusts for the client address (default `1`). Use `0` or `off` only when clients connect directly.
- The CI gate answers "inconclusive" (exit code 2) when a check gave no full result. Before, it passed as soon as one check had run. Scanners that are not installed do not count.
- A check that the approval of the customer does not allow, because it sends POST requests, now has the state `skipped` instead of `blocked`.
- A Stripe test key in a public page is now a medium finding instead of a critical one.
- An unhandled promise rejection now drains and stops the server with exit code 1, like an uncaught exception.
- PostgreSQL now stops a statement on the server after 60 s (`SQL_STATEMENT_TIMEOUT_MS`), ends sessions left idle inside a transaction after 60 s, and names its connections `ishastra`. Before, only the client gave up and the query kept running.
- The server keeps idle connections open 65 s (`ISHASTRA_KEEPALIVE_TIMEOUT_MS`) and the Caddy examples reuse them for at most 30 s. Before, Node closed them after 5 s while Caddy kept them up to 2 minutes, which could answer a request with 502.
- An API key counts as the person who made it. Nobody can approve their own request with a second key, and the key stops working when that person may no longer manage keys in the workspace. Keys made by a platform administrator, and keys made before this version, count for themselves as before.
- Without `ISHASTRA_ALLOWED_DOMAINS` or `ISHASTRA_ALLOWED_EMAILS`, nobody can sign in with Google as soon as an API key or a database is set. Before, this applied only in production.
- Saving the scan schedule needs the second factor, like the other settings of an administrator. Only an administrator can set up the second factor of the administrator workspace.
- A removed trust passport, or one replaced by a newer version, no longer verifies.
- New limits: 1000 entries in an include or exclude list, and 100 characters in the name of an API key. `detected_at` of an incident must be a date.
- Evidence generated with `compliance_pack_id` is checked against the framework of that pack. Before, it was checked against `nta-2077` unless the request also named the framework.
- The documentation was checked against the code: CIDR scope entries, the scripts under `scripts/`, the public API routes and the new checks are now described everywhere.
- Unused bitmap copies of the logo and comments in the source code were removed. Setup and security notes stay in the README and the documents.
- The executive report shows for each target which checks ran in full and when. It gives a rating only when the security headers and the exposed files of at least one target were checked, and lists separately what a check confirmed as fixed, what was only reported as fixed and what a person closed.
- **Download signed JSON** saves the report that is on the screen. Before, it made a new one with another number. Reports and proofs carry the organization name from **Settings**.
- **Regulatory controls** says "Complete" or "Incomplete" instead of "Attested" or "Unproven". The API keeps its words.
- Without a database nothing is kept after a restart. Before, scans, scope and audit log came back from a file but the findings did not, so a bad result looked clean. `ISHASTRA_JOB_QUEUE_FILE` switches the file on.
- The profiles **Mobile** and **Cloud** also check the security headers, so that they can confirm fixes.
- A request may have 100 KB, and 2 MB where files are checked or imported.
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
- The old mappings to the Nepali cyber security policy (a new one is listed under **Added**), Vietnamese law and India's DPDP rules, and the sandbox pack: their clauses were not taken from an original text. Also the rating word in `/api/posture`.
- Organizations and teams, the Integrations page, retest credits, and the routes `/api/assessments`, `/remediation`, `/api/evidence/verify/offline` and `/auth/logout`.
- `scripts/egress-firewall.sh`. If you had applied it, remove its rules:
  `iptables -D OUTPUT -m owner --uid-owner 1000 -j ISHASTRA_EGRESS; iptables -F ISHASTRA_EGRESS; iptables -X ISHASTRA_EGRESS`
- The compliance self-check endpoint `/api/compliance/verify` and the local pilot-flow demo script.
- The setting `GOOGLE_APPLICATION_CREDENTIALS`. Google sign-in needs no service account.
- Example scopes and profiles. [`scope.example.json`](scope.example.json) is the template.

### Fixed

- The number of requests in the coverage of an assessment left out what `nuclei`, `nikto` and `sqlmap` sent. They are counted now. `nmap` and the port check show no number, because they do not send HTTP requests through IshAstra.
- Scheduled scans chose HTTPS for every port whose number ended in `443` (for example 1443). They now choose HTTPS only for port 443.
- **A problem that was still there could get a signed proof of fix.** This happened when the sign-in had expired and the site showed its login page, when a scan without a sign-in followed one with a sign-in, and when a parameter, script or API endpoint was no longer linked or came after the first 15 parameters. IshAstra now confirms a fix only when the target answers at the same address and with the same kind of sign-in, and it looks at the place of the earlier finding again. **If you ran the code from `main` before this release, check its proofs of fix again:** start a new assessment of the target, with fresh sign-in headers where you used them. A problem that is still there opens its finding again. For a page that nothing links to any more, call `POST /api/findings/:id/retest`.
- The Active Injection Probe counted as complete when its attacks got no answer (for example HTTP 429), or when a page had more than 15 parameters. It is now shown as incomplete.
- The Active Injection Probe missed database, directory and script errors on pages with HTTP 500, and reported a leaked system file when the page always contains a text like `[fonts]`.
- Sign-in headers were sent to other hosts inside the scope after a redirect, and unencrypted after a redirect from HTTPS to HTTP. They now stay with the target.
- With sign-in headers, the crawler and the Active Injection Probe opened links such as `/logout` and ended the session, so later checks saw nothing. They open links that look like sign-out or delete without the headers.
- Built-in checks read `&amp;` in a link as part of a parameter name, so the Active Injection Probe did not test the second and later parameters of such links.
- The OpenAPI Analyzer hid endpoints that gave no usable answer. It is now shown as incomplete.
- CI did not notice when a whole group of tests was skipped.
- Hostile input can no longer keep the server busy for seconds or fill its memory: deeply nested JSON, pages of a scanned site, OpenAPI documents, evidence bundles and imports with one very long value. Requests over the rate limit are refused before their content is read.
- A scan with a sign-in no longer signs itself out through a redirect, a script address or a link with an encoded character.
- `POST /api/reports/executive/verify` checks the report that was sent, not a second one hidden inside it.
- Text from an imported finding can no longer add headings, links or HTML to the remediation brief.
- Using an API key can no longer undo its revocation by another server process.
- A key without the administrator role can no longer start a scan with the policy of another workspace.
- The health check of the Caddy container always failed, so `docker compose up --wait` never finished. Compose now also passes on `ISHASTRA_MAX_SCANS`, `ISHASTRA_MAX_SCANS_PER_WORKSPACE` and `ISHASTRA_MAX_WAITING_PER_WORKSPACE`.
- The light theme has readable contrast for the borders of fields and for "low" and gold text in a highlighted row.
- With several servers on one database, an assessment in the background was lost when its server crashed before another one had noticed it. The other server now takes it over.
- Removing the newest entries of the audit log was not noticed. Their number and hash are now signed, and `/api/audit/verify`, `/api/ready` and the reports show when entries are missing.
- When an administrator opened the report of a single assessment of another workspace, it was signed with the name, scope and targets of the administrator's workspace.
- Without an API key and a database, another website that was open in the same browser could change or erase the data. The server now answers only its own page on `localhost` and scripts on the same computer.
- Assessments started at the same moment could pass the target limit of the plan and the limit of waiting scans.
- The executive report could split a number in its summary over two lines, so that 12 looked like 1 and 2.
- A policy could be created for a workspace that does not exist. This now answers 404.
- A firewall or a maintenance page that answers every address in the same way could make a problem look fixed. IshAstra now also asks for a page that does not exist, and confirms nothing when that answer has changed.
- A public folder that nothing links to any more counted as fixed. It is now visited again.
- A check counted as complete although a port did not answer, a scanner crashed, single requests got no answer or a list of results was cut. The scan is now incomplete, and confirms no fix.
- Opening a finding again left its proof of fix valid.
- The page **Regulatory controls** and the signed control bundle could call a control complete that the report counted as failing, for example with an open high finding. All three now follow one rule.
- A hostile web page could block the server for seconds with a text that is slow to search.
- When PostgreSQL stopped answering without closing the connection, requests waited forever. They now end after 60 seconds with HTTP 503.
- A second server on the same database started the running scans of the first one again when it started. It now continues only scans whose server is gone, after one to two minutes, also without a restart.
- With more than 5,000 entries in the audit log, a workspace could miss its own older entries on the page **Audit log**.
- An auditor link could show an organization name that its creator typed. It shows the name of the workspace, and a testing permit names the workspace that issued it.
- A line break in an exported audit entry could forge a second one in the CEF format.
- The address of Azure's internal service (168.63.129.16) is refused as a target.
- A server without an API key and a database, such as `npm run dev`, asks nobody to sign in, but everybody in the same network could open it. It can now be reached only from its own computer.
- When its port is already in use, the server says so and stops. Before, it showed an unrelated error.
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
