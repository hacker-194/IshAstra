# Architecture

One Node.js process (Express 5) serves the API and the dashboard and writes to PostgreSQL. With Docker Compose, a second one runs the scans.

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

The audit entry is written before the first connection to a target. If it cannot be stored, the scan does not start.

## Code

| Files | Content |
|---|---|
| `server.js` | Start-up, configuration, access control, workspace state and storage, the audit log, the scan queue and scheduler; it hands its state to the route modules |
| `routes/` | One module per area of the API: platform (health, readiness, settings, overview), scope, audit log, assessments and the CI gate, schedules, reports, assets, findings, policies, workspaces, sign-in and keys, approvals and domains, imports, compliance and evidence, regulatory controls, passports |
| `lib/request_fields.js`, `lib/http_error.js` | Checks of request fields shared by several route modules, and the error type that the API returns as a 4xx answer |
| `scripts/` | Setup (`setup.sh`), database migrations, preflight checks, backups and restores, image test, load test, offline bundle check |
| `ee/` | The enterprise edition: permits, independent reviews, evidence packs, creating workspaces. `server.js` loads it when `ISHASTRA_ENTERPRISE=1`. |
| `bin/`, `mcp/` | The command-line tool, and the MCP server for AI assistants |
| `lib/config.js`, `lib/env.js` | Reading and checking the settings |
| `lib/scope_gate.js`, `lib/approvals.js`, `lib/domain_verify.js` | Decides whether a target may be scanned; customer approvals and proof of domain ownership |
| `lib/ssrf_guard.js`, `lib/egress_proxy.js`, `lib/network_guard.js` | Every outgoing connection: address checks, filtering proxy for external scanners, guard inside the process |
| `lib/scanner.js`, `lib/adapters.js` | The checks, profiles, time limits, SARIF and the CI gate |
| `lib/scan_worker.js`, `scripts/scanner.mjs` | The scanner as a process of its own, and its connection to the server |
| `lib/job_queue.js` | Continuing scans after a restart, and removing old assessments |
| `lib/findings.js`, `lib/importers.js`, `lib/cvss.js` | Deduplication, import of Nuclei, ZAP, SARIF, Nmap and Ghidra results, CVSS scores |
| `lib/audit_chain.js`, `lib/control_bundle.js`, `lib/fix_proof.js`, `lib/executive_report.js` | Audit log, signatures, proof of fix, reports |
| `lib/compliance.js`, `lib/compliance_packs.js`, `lib/regulatory_controls.js`, `compliance_packs/` | Frameworks, clauses with their sources, and the evidence they need. The wording of every clause is in `lib/compliance.js`. |
| `lib/trust_network.js` | Trust Passports |
| `lib/sign_in.js`, `src/lib/firebase-admin.ts`, `lib/permissions.js`, `lib/auth_guard.js`, `lib/mfa.js` | Sign-in with Google or an API key, roles, plans, allowlist, second factor |
| `lib/rate_limit.js` | Limits for requests from one address |
| `lib/logger.js`, `lib/metrics.js`, `lib/error_monitor.js` | Logs, Prometheus metrics, error reports |
| `src/db/`, `drizzle/`, `scripts/migrate.mjs` | Tables, storage and migrations |
| `public/` | The dashboard: plain HTML, CSS and JavaScript modules, no build step |

## Scope and network

1. A target must match `include` (a host name, `*.example.com` or a public IP address or CIDR range), must not match `exclude`, must use an allowed port, and the scope must not have ended. A policy can narrow this further. Every refusal is written to the audit log.
2. The host name is resolved once and every address is checked. Private, loopback, link-local, carrier-grade NAT and cloud metadata addresses are refused, as are excluded addresses behind an allowed name. The connection then uses the checked address.
3. Redirects are checked in the same way before they are followed.
4. External scanners get a filtering proxy that applies the same rules to every request. The proxy makes the HTTPS connections itself, and it reads the requests inside a tunnel, so it also controls what is sent to HTTPS sites. It lets `GET`, `HEAD`, `OPTIONS` and `POST` through, or the methods that the customer approved. `nmap` gets the checked address and does no name lookups.
5. Changing or withdrawing a scope, a policy or an approval stops running scans: at once on the same server, within about a second on others.

If a site answers with an anti-bot page (Vercel, Cloudflare, AWS WAF), the header check is reported as `blocked`, the assessment as `partial`, and the headers of that page are not judged.

**Scanner process.** A scanned site may be hostile and may find a weakness in a scanner. With `ISHASTRA_SCANNER_SOCKET`, which Docker Compose sets, the server therefore sends each scan to a second process through a Unix socket. That process has none of the server's secrets and, with Docker Compose, no network connection to PostgreSQL or to the server. It gets only what this scan needs: the target, the scope, the checks, the places of earlier findings and the sign-in headers. The server tells it at once when the scope changes or the scan is cancelled. It refuses an answer that is not exactly in the expected form, so a scanner that was taken over can falsify results, but cannot write anything else. The header check of a Trust Passport and the proof that a domain is yours are single requests, which the server still makes itself.

**Sign-in headers.** An assessment can take `auth_headers`, a JSON object of at most 12 headers (for example `Cookie` or `Authorization`). IshAstra's own checks send them with each request. They go only to the host and port of the target, and never from HTTPS to HTTP; redirects to other hosts inside the scope are followed without them, and the assessment then counts as one without a sign-in. Links that look like sign-out or delete are also opened without them. IshAstra stores them encrypted (AES-256-GCM) with a key derived from `ISHASTRA_AUDIT_HMAC_KEY`, bound to the workspace, never returns them in a response, and uses them again for a retest. The audit log records only that sign-in headers were used. External scanners do not get them.

**Two accounts.** With `second_auth_headers`, a second set under the same rules, the Two-Account Access Check runs in addition to the profile. It opens the same pages with both accounts and collects addresses of records (an ID in the path or in a parameter) that only the first account is shown. It then opens up to 12 of them with the second account and without a sign-in. When the second account gets most of the values of the record and a visitor without a sign-in does not, IshAstra reports it. It compares with a record ID that does not exist, so a page that looks the same for every ID is no finding. Only `GET` is used, and the values are not stored. If one of the two sign-ins gets the same answers as no sign-in, or if there is nothing to compare, the check counts as incomplete and cannot confirm a fix.

Limits that you should know:

- External scanners are native programs. Only a firewall can stop connections that they open on their own.
- Checks for out-of-band callbacks, app packages (APK, IPA) and cloud accounts are not included.

## Data

| Table | Content |
|---|---|
| `workspace_records` | All records by collection: workspaces, keys, policies, scopes, assessments, targets, findings, evidence, reviews, passports, permits, approvals, incidents, domain verifications |
| `workspace_state` | Platform settings, the scope of the administrator workspace, schedule |
| `audit_entries` | The audit log |
| `revoked_permit_ids` | Revoked permits |
| `users` | People who signed in with Google |

The server keeps the records in memory and writes each change through to PostgreSQL. A request is answered only after its changes are stored. Several servers can share one database: they reload when another one has changed something, claim jobs and schedules with database locks, and append to the audit log one at a time. When a server is gone, another one continues its scans after one to two minutes. This is meant for replacing a server without downtime, not for more speed: [CLAIMS.md](CLAIMS.md#status) has the measured numbers. Databases in several regions have not been tested.

Without a database everything is in memory. This is for trying it out; in production the server refuses to start that way. Without a database and without an API key everybody is an administrator, so the server listens only on `127.0.0.1` and refuses requests for another host name or from another website.

**Audit log.** Each entry contains the hash of the previous one and is sealed with `ISHASTRA_AUDIT_HMAC_KEY`. Changing, removing or reordering entries breaks the chain. The number and hash of the newest entry are signed and stored next to the log, so removing the newest entries is noticed too. Not noticed: an older copy of the whole database that somebody puts back, and, in a log that began before this signature existed, the removal of everything written since together with the signature. Export the log regularly to a system that the database administrator cannot change. `GET /api/audit/verify` checks it from the first entry; when it is broken, `/api/ready` answers 503 and no control counts as proven. `GET /api/audit/export` returns the latest entries (at most 2,000) for a SIEM, as NDJSON or CEF.

**Second factor.** Each person of a workspace has their own record in the collection `mfa_states`, called `<workspace>/<person>`. Its secret is stored encrypted (AES-256-GCM) with a key derived from `ISHASTRA_AUDIT_HMAC_KEY`, and the encryption is bound to that record. The time step of the last accepted code is stored too, so that no code works twice. Changing the scope, deciding an approval, managing API keys and issuing a testing permit (enterprise edition) ask for a code of the person who acts, when `ISHASTRA_REQUIRE_MFA=1` is set or somebody in the workspace has a second factor. That is what the record `<workspace>` stands for, so the workspace stays protected when this person leaves.

**Signatures** of bundles, reports, passports and permits are HMACs with secrets of your installation: your own server, or whoever has the secret, can verify them. A proof of fix has an Ed25519 signature, which anybody can verify with the public key. That key is derived from `ISHASTRA_BUNDLE_SECRET`.

**Proof of fix.** Each finding remembers the check that found it. **Check the fix** runs the same assessment once more; any later assessment counts too. The finding is fixed and has a proof only when that check ran in full (state `ok`, or `incomplete` only because the page has more parameters than the limit), the target answered at the same address and with the same HTTP status as before, also for a page that does not exist, both assessments had a sign-in or both had none, and the problem was not found. Checks that follow links look at the place of an earlier finding again, even when no link leads there any more. There they also try values that get past common wrong fixes. When the site answers such a value in another way than a harmless one, they send it in a parameter that the site does not know: a firewall refuses it there too, the site itself does not. After a refusal by a firewall, or when the site still fails on the value, the finding stays undecided, and the result names the reason. When a later assessment finds the problem again, the finding is open again, and `/verify` says that the proof is no longer current. A person can also report a fix, but that gives no proof and does not count for the regulatory controls.

**Retention.** Records are kept until you delete them.

## Roles and plans

| Role | May |
|---|---|
| `viewer` | read |
| `operator` | also run assessments, change findings, record reviews |
| `policy_manager` | also write policies |
| `approver` | also change scope, approvals, permits and API keys |
| `admin` | the same; in the administrator workspace also platform settings, tenants, schedule and error log |

Somebody who signs in with Google is `admin` when listed in `ISHASTRA_ADMIN_EMAILS`, has the role that an administrator gave them when they were added to a workspace (`members` of the tenant), and is otherwise `approver` in a workspace of their own. Each person sees only one workspace; administrators see all. The server accepts a Google token for ten minutes after its issue, and the page gets a new one every five minutes, which Firebase refuses for a disabled account. After 12 hours people sign in again, which Google refuses for a suspended account.

| Plan | Targets | Also includes, in the enterprise edition |
|---|---|---|
| `free` | 10 | |
| `standard` | 50 | Testing permits, evidence packs |
| `pro` | 250 | Independent reviews |
| `enterprise` | 1,000 | |
| `unlimited` | no practical limit | |

## API

Send `Authorization: Bearer <key>`. If a sensitive action answers 403 with the code `mfa_code_required`, repeat it with the header `X-MFA-Code`. The code `mfa_enrollment_required` means that the person behind the key has no second factor yet. Errors are JSON with `detail`.

The client address for rate limits uses `ISHASTRA_TRUST_PROXY` trusted proxy hops (default `1`). Set it to your real proxy count. Use `0` or `off` only when IshAstra is reached directly.

| Path | Purpose |
|---|---|
| `/api/assess`, `/api/assess/:id`, `…/sarif`, `…/cancel` | Run and read assessments; `"async": true` answers 202 at once |
| `/api/assess/batch` | One assessment per target from `targets` (a list or one URL per line, at most 50); `"async": true` answers 202; a refused target is reported in `results` and the others continue |
| `/api/ci/gate` | One call for pipelines, see [DEPLOYMENT.md](DEPLOYMENT.md#scans-from-a-ci-pipeline) |
| `/api/assets`, `/api/findings`, `/api/imports/findings` | Targets, findings, retest, import (Nuclei, ZAP, SARIF, Nmap, Ghidra JSON; at most 2 MB and 5,000 results) |
| `/api/remediation-brief` | Open findings with owners, due dates and fix guidance, as JSON or Markdown (`?format=markdown`) |
| `/api/scope`, `/api/policies`, `/api/approvals`, `/api/domains` | Authorization |
| `/api/evidence`, `/api/reports/executive`, `/api/audit` | Evidence, report, audit log, each with `verify` |
| `/api/controls`, `/api/posture`, `/api/drift`, `/api/incidents`, `/api/compliance` | Controls, auditor link issue and revoke, incident drafts, frameworks |
| `/api/passports`, `/api/permits`, `/api/ptaas/reviews` | Passports; permits and independent reviews (enterprise edition) |
| `/api/auth/api-keys`, `/api/auth/mfa`, `/api/settings`, `/api/tenants`, `/api/schedules` | Administration. `/api/schedules/run` answers after its scans, or with `"async": true` as soon as they are started |
| `/api/findings/:id/retest`, `/api/findings/:id/proof` | Check a finding again, download the proof |
| `/api/health`, `/api/ready`, `/api/auth/client-config`, `/api/public/passport/:id`, `/api/public/signing-key`, `/api/public/proofs/verify`, `/api/reports/executive/verify`, `/api/controls/auditor/:token`, `/api/controls/auditor/verify` | Public |

`DELETE /api/controls/auditor/links` revokes all auditor links of a workspace. Domains are proven with a DNS record on the page **Customer Approvals**. The dashboard has pages for incidents and forms to import scanner results and to create or revoke auditor links, so these need no script.
