# Deployment

- [Settings](#settings)
- [Running on a small machine](#running-on-a-small-machine)
- [Docker Compose](#docker-compose)
- [Public server](#public-server)
- [Without Docker](#without-docker)
- [External scanners](#external-scanners)
- [Google sign-in](#google-sign-in)
- [People and access](#people-and-access)
- [Scope and approvals](#scope-and-approvals)
- [Scans from a CI pipeline](#scans-from-a-ci-pipeline)
- [Proof of fix](#proof-of-fix)
- [Remediation brief](#remediation-brief)
- [Import scanner results](#import-scanner-results)
- [Regulatory controls and incidents](#regulatory-controls-and-incidents)
- [Backups](#backups)
- [Upgrades](#upgrades)
- [Monitoring](#monitoring)
- [Lost audit key](#lost-audit-key)
- [Lost second factor](#lost-second-factor)
- [Go-live checklist](#go-live-checklist)

## Settings

All settings are in `.env` in the project folder. [`.env.example`](../.env.example) explains each one. `scripts/setup.sh` creates it. By hand:

```bash
mkdir -p secrets   # otherwise Docker creates it, and it belongs to root
cp .env.example .env
chmod 600 .env
for name in ISHASTRA_API_KEY ISHASTRA_AUDIT_HMAC_KEY ISHASTRA_BUNDLE_SECRET ISHASTRA_PASSPORT_SECRET SQL_PASSWORD SQL_ADMIN_PASSWORD; do
  sed -i "s/^$name=.*/$name=$(openssl rand -hex 32)/" .env
done
sed -i "s/^SQL_ADMIN_USER=.*/SQL_ADMIN_USER=ishastra_owner/" .env
```

Then set `ISHASTRA_ALLOWED_DOMAINS` or `ISHASTRA_ALLOWED_EMAILS`: who may sign in with Google.

In production the server refuses to start when a secret is missing, shorter than 16 characters or a placeholder, when the database is not configured, or when nobody is allowed to sign in.

Keep a copy of the four `ISHASTRA_*` secrets in a password manager:

- `ISHASTRA_AUDIT_HMAC_KEY` cannot be changed on an existing database, see [Lost audit key](#lost-audit-key).
- When `ISHASTRA_BUNDLE_SECRET` or `ISHASTRA_PASSPORT_SECRET` changes, bundles, reports, proofs of fix, passports and permits signed before no longer verify.

Check the settings and the database at any time:

```bash
docker compose exec ishastra node scripts/preflight.mjs   # with Docker
npm run preflight                                # without Docker
```

## Running on a small machine

IshAstra runs on a modest laptop: two Node.js processes (the server, and the scanner with about 60 MB at rest) plus one small PostgreSQL. You do not need Kubernetes or Supabase.

- **Trial / tiny:** leave the `SQL_*` variables unset to use in-memory storage (no database). Good for a demo, not for real data.
- **Small organization:** run one small self-hosted Postgres so data stays on your own machine (data residency), or use a managed Postgres — see [Supabase as the database](#supabase-as-the-database) — if sending data off-site is acceptable for you.
- **Scan concurrency** is the main memory lever: each running scan can launch external scanners. On a small machine, lower these in `.env` (e.g. `ISHASTRA_MAX_SCANS=2`, `ISHASTRA_MAX_SCANS_PER_WORKSPACE=1`):
  - `ISHASTRA_MAX_SCANS` (default 12) — total scans running at once.
  - `ISHASTRA_MAX_SCANS_PER_WORKSPACE` (default 4) — per workspace; never more than `ISHASTRA_MAX_SCANS`.
  - `ISHASTRA_MAX_WAITING_PER_WORKSPACE` (default 100) — queued scans per workspace before new requests are refused.
- **Old assessments** stay in memory. 20,000 of them took about 340 MB in a test, so the 1 GB container is full at very roughly 80,000. Set `ISHASTRA_KEEP_ASSESSMENTS_DAYS` (for example `365`) to remove older ones. This cannot be undone without a backup.

Each value is clamped to a safe range, so a mistaken setting can never remove the limit.

## Docker Compose

`scripts/setup.sh <your e-mail address>` does everything for a computer of your own, see the [README](../README.md#install).

- You need Compose 2.24.4 or newer.
- The application listens on `127.0.0.1:3000`, the proxy on `127.0.0.1:443`. PostgreSQL is reachable only inside the Compose network.
- The container `migrate` applies database migrations at every `docker compose up` and then ends. `docker compose ps -a` shows it as exited.
- All scans run in the container `scanner`, because a scanned site may be hostile. It has none of the secrets and a network of its own, from which it cannot reach PostgreSQL or the application. The application sends it each scan through a Unix socket in a shared volume. When it restarts during a scan, that scan starts again once.
- It runs as an ordinary user with a read-only file system. `./secrets` is available as `/app/secrets`, for example for a scope file or the certificate of a private authority.
- To use your own PostgreSQL (15 or newer), set `SQL_HOST`, `SQL_DB_NAME`, `SQL_USER` and `SQL_PASSWORD`. Set `SQL_SSL=1` when it is on another host. The server certificate is checked; for a private authority set `NODE_EXTRA_CA_CERTS=/app/secrets/ca.pem`, or without Docker the path of the file on this computer.

### Published image

`ghcr.io/hacker-194/ishastra-server` saves you the build. The Release workflow publishes it after it has started the image, scanned with it and found no critical weakness that has a fix. The version `edge` is for trying out the newest code. Each release has its number, for example `:1.0.0`; use a number on a real server. If the download is refused, no image is published for that version: build it yourself with `docker compose up -d --build`.

It contains `nuclei`, but not `nmap`, `nikto` and `sqlmap`: their licenses limit passing them on. To use those, [build the image yourself](#external-scanners).

1. Copy the project folder to the server and create `.env` as described under [Settings](#settings).
2. Set `ISHASTRA_IMAGE=ghcr.io/hacker-194/ishastra-server:1.0.0` in `.env`.
3. Download and start it:

   ```bash
   docker compose pull ishastra
   docker compose up -d --no-build
   ```

For a public server add the two `-f` options of [Public server](#public-server) to both `docker compose` commands. Wherever this guide says `--build`, use `pull` and `--no-build` instead.

`scripts/test-image.sh <image>` tests an image on a computer where IshAstra is not running.

### Supabase as the database

IshAstra uses Supabase as an ordinary PostgreSQL. It needs the database password and none of the API keys (`sb_publishable_…`, `sb_secret_…`). Everything it stores, findings and the audit log included, is then in the region of that project.

1. Create a project of its own for IshAstra, in the region nearest to the server. The region cannot be changed later, and every change waits for about seven round trips to the database: 1.4 seconds at a distance of 200 ms.
2. In the database settings, download the certificate, save it as `secrets/supabase-ca.crt`, and switch on **Enforce SSL on incoming connections**.
3. Under **Connect → Session pooler** you find the host and the user. Do not use the transaction pooler (port 6543): IshAstra needs locks that last longer than one transaction.
4. Set in `.env`:

   ```ini
   SQL_HOST=<host of the session pooler>
   SQL_PORT=5432
   SQL_DB_NAME=postgres
   SQL_USER=postgres.<project>
   SQL_PASSWORD='<database password>'
   SQL_POOL_MAX=10
   SQL_SSL=1
   NODE_EXTRA_CA_CERTS=/app/secrets/supabase-ca.crt
   BACKUP_POSTGRES_VERSION=17
   ```

   `BACKUP_POSTGRES_VERSION` is the major version of the database. A backup warns when it does not fit.
5. `docker compose up -d --build`, then `docker compose exec ishastra node scripts/preflight.mjs`.

- Supabase can serve tables over the internet to anyone with the publishable key. Every migration and every restore takes these rights away from the tables of IshAstra and fails if that does not work. Row level security is a second lock: without the rights, or with them granted again by mistake, the roles `anon` and `authenticated` see no rows.
- Supabase pauses projects of its free plan after a week with little activity. IshAstra does not work until you resume the project.
- To move existing data, make a [backup](#backups) before step 4, stop the application after step 4 with `docker compose stop ishastra`, restore the backup, and go on with step 5. `ISHASTRA_AUDIT_HMAC_KEY` must stay the same.
- The container `ishastra-postgres` still starts and keeps its old data, but is not used.

## Public server

[`docker-compose.production.yml`](../docker-compose.production.yml) makes the proxy public on ports 80 and 443 with a certificate that Caddy obtains and renews. It also requires a second factor, a recorded customer approval for scans, and a second person who gives that approval.

1. Point a DNS `A` or `AAAA` record at the server and open ports 80 and 443.
2. Set `ISHASTRA_DOMAIN=security.example.com` (the name only) and `ISHASTRA_PUBLIC_URL=https://security.example.com` in `.env`.
3. Start it, and use both files in every later `docker compose` command:

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.production.yml up -d --build
   ```

4. Check the certificate and the headers:

   ```bash
   curl -fsS https://security.example.com/api/ready
   curl -sI https://security.example.com/ | grep -i 'strict-transport-security\|content-security-policy'
   ```

The certificates are in the volume `ishastra_caddy_data`.

If you use another proxy or load balancer, let it terminate TLS and pass requests to `127.0.0.1:3000`. There must be exactly one proxy in front of the application, and it must set `X-Forwarded-For`, because the rate limits are counted per address. Let it wait at least 10 minutes for an answer (nginx: `proxy_read_timeout 600s;`), or 30 minutes with [external scanners](#external-scanners): the [CI gate](#scans-from-a-ci-pipeline) answers only when the scan is finished. [`examples/Caddyfile.production`](../examples/Caddyfile.production) is written for Compose; elsewhere change the upstream to `127.0.0.1:3000`.

## Without Docker

You need Node.js 22 or newer and PostgreSQL 15 or newer.

```bash
npm ci --omit=dev
npm run db:migrate
npm run preflight
npm start
```

Run `npm start` under a service manager that restarts it. After an unexpected error the server stops with exit code 1 instead of continuing in an unknown state.

**Only the proxy may reach the server.** The server itself has no HTTPS, and somebody who reaches it past the proxy can also get around the rate limits. `ISHASTRA_HOST=127.0.0.1` lets only programs on the same computer connect. When the [proxy](#public-server) runs on another computer, set the address of the server in the private network, and let a firewall allow only the proxy. Without this setting the server listens on every address, and `preflight` warns about it.

**Two database users.** `SQL_ADMIN_USER` owns the tables. Only migrations and backups use it. The application connects as `SQL_USER`, which can read and write records, but cannot change tables and can only add entries to the audit log. The migration creates this user if it is missing. `scripts/setup.sh` sets up both.

An installation from before has one user for everything, and `preflight` warns about it. With Docker, change `.env` and run `docker compose up -d`:

```ini
SQL_ADMIN_USER=ishastra_app
SQL_ADMIN_PASSWORD=<the value that SQL_PASSWORD had until now>
SQL_USER=ishastra_server
SQL_PASSWORD=<a new password, for example from: openssl rand -hex 32>
```

Without Docker, give `SQL_ADMIN_PASSWORD` only to `npm run db:migrate` and the backup, not to the server.

**The scanner as a user of its own.** Without this, scans run inside the server, next to its secrets, and `preflight` warns about it. Create a second user in the group of the server who cannot read `.env`, and start the scanner as that user, in a folder that both can open:

```bash
umask 007
ISHASTRA_SCANNER_SOCKET=/run/ishastra/scanner.sock node scripts/scanner.mjs
```

Set the same `ISHASTRA_SCANNER_SOCKET` in `.env` of the server. Give `ISHASTRA_EXTERNAL_SCANNERS` to the scanner, and `ISHASTRA_SCAN_MIN_INTERVAL_MS` to both. Update and restart both together.

**Private networks.** Private, loopback and cloud metadata addresses are always refused as targets.

## External scanners

`nmap`, `nuclei`, `nikto` and `sqlmap` are off by default. With Docker, set `ISHASTRA_EXTERNAL_SCANNERS=1` in `.env` and build again with `docker compose up -d --build`. That installs all four fixed versions and makes the image about 450 MB larger. Set `ISHASTRA_EXTERNAL_SCANNERS=nuclei` to build with `nuclei` only, as the published image does. Without Docker, install the programs yourself.

- They send thousands of requests. On a small test website `nikto` sent about 4,000, and `nuclei` about 10,000 in four minutes, using about 430 MB of memory. Agree on a time with the owner of the target.
- Each server runs at most two of these programs at once. Other scans wait for their turn, so many scans started together take longer.
- When approvals are required, `nuclei`, `nikto`, `sqlmap` and the GraphQL introspection check need one that includes the method `POST`. Requests that can change files, such as `PUT` and `DELETE`, are refused unless the approval names them.
- IshAstra gives them only targets inside the scope and sends their web traffic, also to HTTPS sites, through its own filtering proxy. It cannot control every connection such a program opens. With Docker Compose they have no secrets and no way to PostgreSQL; use a firewall on the host to allow only what you need.
- Read their licenses in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) before you pass the image on or offer it as a service.

## Google sign-in

Signing in with an API key always works. On `localhost` Google sign-in works at once, through the Firebase project of IshAstra, whose owner can then see which accounts signed in. For your own host name, or when nobody else should see this, use your own project:

1. Create a Firebase project, enable Google as a sign-in provider and register a web app.
2. Put its settings into [`firebase-config.json`](../firebase-config.json) and restart the application. These values are public; no service account is needed.
3. Add your host name under Authentication → Settings → Authorized domains, and remove names you do not use.

People sign in again after 12 hours. Keep the clock of the server right: when it is more than five minutes fast, Google sign-ins can fail.

## People and access

| Setting | Effect |
|---|---|
| `ISHASTRA_ALLOWED_DOMAINS`, `ISHASTRA_ALLOWED_EMAILS` | Who may sign in. Without either list nobody can. Everybody gets a workspace of their own, unless an administrator added them to another one. |
| `ISHASTRA_ADMIN_EMAILS` | Who administers the platform. They share the administrator workspace. |
| `ISHASTRA_API_KEY` | The first administrator key. It cannot be revoked in the dashboard, only changed in `.env`. |

**People of one customer.** On the **Tenants** page, **People** adds the Google accounts that share a workspace, each with one of the roles below. They need no entry in the settings above, and see only this workspace. Name at least two with the role `approver` when an independent approver is required. Scripts send `PATCH /api/tenants/<ID>` with `{"members": {"asha@example.com": "approver"}}`; the list replaces the one before.

**When somebody leaves**, remove them under **People**, which works at once, or from the settings, followed by a restart. Somebody who may sign in because of `ISHASTRA_ALLOWED_DOMAINS` has a workspace of their own: suspend it under **Tenants**. Their next request is refused, and so are the API keys they made, including those in a shared workspace. Keys that a platform administrator made, or that were made before this rule existed, go on working: revoke them under **Settings**.

It is not enough to suspend their Google account: they could go on for up to 12 hours, and their API keys without an end. After you disable an account in the Firebase console, its sign-in ends within ten minutes, but its API keys go on working too.

**API keys** work until they are revoked, or until the person who made them may no longer manage keys in that workspace. Give each script its own key with the lowest role that is enough: `viewer` reads, `operator` runs assessments, `policy_manager` also writes policies, `approver` also changes scopes, permits and keys.

**Tenants.** On the **Tenants** page administrators see all workspaces, change their plan and suspend them. The plan limits how many targets a workspace may have. In the [enterprise edition](../README.md#editions) they also create workspaces for other organizations; there permits need the plan `standard` and independent reviews need `pro`.

**When a customer leaves**, hand over their reports and evidence, suspend the workspace and select **Delete**. This deletes its scans, findings, evidence, scope, permits, API keys and people for good. The audit log keeps its entries, and older backups contain everything until they expire. The ID is not given out again.

**Second factor.** Each approver and administrator has their own: an authenticator app and eight recovery codes, set up under **Settings**. They are asked for a code when they create or revoke keys, change the scope, give an approval, issue a testing permit, or for other sensitive actions. As soon as one of them has a second factor, all of them in that workspace need their own. With `ISHASTRA_REQUIRE_MFA=1` this is so in every workspace from the start. The other roles are never asked. Every code works once, and five wrong codes lock that sign-in or key out for five minutes. If somebody loses theirs, see [Lost second factor](#lost-second-factor).

**Second factor of an API key.** A key that a person makes needs the codes of that person. A key from a platform administrator stands for the person who receives it and gets its own second factor, but only in its first seven days: an old key that somebody finds must not get one. So create such a key when it is needed, and let its owner set up the second factor at once. Scripts send the code in the header `X-MFA-Code`. The key from `ISHASTRA_API_KEY` has its own second factor too.

## Scope and approvals

A scope names hosts (`app.example.com` or `*.example.com`) or public IP ranges (for example `198.51.100.0/24`, CIDR), exclusions, ports, the person who authorized it, the reference of the written permission and an end date. Record it on the **Scope** page or with `POST /api/scope`.

A scope file is optional. Copy [`scope.example.json`](../scope.example.json), replace every placeholder and set `ISHASTRA_SCOPE_FILE`, for example to `secrets/scope.json`. It applies to the administrator workspace. At a start, a file that was added, changed or removed since then replaces the scope saved in the dashboard; otherwise the saved scope stays.

- `*.example.com` covers every name below `example.com`, but not `example.com` itself. An exclusion works the same way: to keep `pay.example.com` and everything below it out, exclude `pay.example.com` and `*.pay.example.com`.
- Changing or withdrawing a scope stops running scans that it no longer covers.
- A policy can only narrow the scope.
- A permit can only name hosts of the scope and ends with it at the latest. Permits that were already issued stay valid until you revoke them.

**Customer approval.** With `ISHASTRA_REQUIRE_APPROVAL=1` a scan needs an approval of exactly the current scope. Request, give and revoke it on the page **Customer Approvals**, or with `POST /api/approvals` (`approver_email`, optionally `methods` and `expires_at`) and `POST /api/approvals/<id>/decide` (`{"decision": "approve"}`). IshAstra sends no e-mail: tell the approver yourself. Every change of the hosts, ports or end date of the scope ends its approvals. With `ISHASTRA_REQUIRE_INDEPENDENT_APPROVER=1` another person or key must decide. The same setting applies when a finding is marked as false positive or accepted risk: it stays open until an approver who is somebody else chooses the same status. An approval without the method `POST` also stops `nuclei`, `nikto` and `sqlmap`.

**Domain ownership.** On the same page you get a DNS `TXT` record for a domain. When IshAstra finds it, whoever asked controls the domain. This supports the written approval and does not replace it.

**Scheduled scans** of the registered targets of the administrator workspace that are inside its scope are off until an administrator switches them on under **Assessments → Scheduled Scans**.

## Scans from a CI pipeline

Create a key with the role `operator`, store it as a secret of the pipeline and call the gate:

```bash
curl -sS -X POST https://security.example.com/api/ci/gate \
  -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"target": "https://app.example.com/", "fail_on": "high"}' -o gate.json
jq '{passed, reason, counts}' gate.json
exit "$(jq -r .exit_code gate.json)"
```

| `exit_code` | Meaning |
|---|---|
| 0 | No finding of this severity or higher |
| 1 | At least one such finding |
| 2 | No answer: the target was not reached or is out of scope, the request was wrong, or a check gave no full result. `reason` names these checks. Scanners that are not installed, and checks that the approval of the customer does not allow, do not count |

`fail_on` is `critical`, `high`, `medium` or `any`. The answer also contains the findings as SARIF. [`.github/workflows/security-gate.yml`](../.github/workflows/security-gate.yml) is a complete example.

## Proof of fix

1. On the **Findings** page select **Check the fix** after the fix. IshAstra repeats the check that found the problem.
2. When the problem is gone, the finding is marked as fixed. **Proof of fix** downloads a signed JSON file.
3. Send the file to whoever needs it. They check it at `https://<your server>/verify`, without an account. The page also says when the problem has come back since.

**Not decided** means that the check could not test the problem in full. The message names the reason:

- A firewall refuses the test values. It hides the problem from IshAstra too, so let the address of your IshAstra server through for the time of the check.
- The website still fails on a test value, for example with HTTP 500. Then it does not handle the value cleanly yet. Look in its log for the error.
- The website answers in another way than before, or the sign-in has expired. Start a new assessment when it is back to normal, with fresh sign-in headers if you used them.

To check it without your server, they need your public key. Publish it, or hand it over with the contract:

```bash
curl -fsS https://security.example.com/api/public/signing-key
node bin/ishastra.mjs verify-bundle proof-of-fix.json --public-key=<key>
```

The key belongs to `ISHASTRA_BUNDLE_SECRET`. When the secret changes, keep the old public key so that old proofs can still be checked offline.

## Remediation brief

On the **Findings** page, select **Remediation brief (Markdown)**. The same data is at `GET /api/remediation-brief`, and `?format=markdown` returns the Markdown file. The brief lists every open finding, worst first, with its target, CWE, status, owner, due date, fingerprint and the fix advice of the check that found it. It also repeats the authorized hosts, ports, the person who authorized the scope and the reference of the written permission, so the team that applies the fixes has the same rules as the tester. After a fix, select **Check the fix** to prove that the problem is gone.

## Import scanner results

On the **Findings** page, select **Import results**, choose the format (Nuclei, ZAP, SARIF, Nmap or Ghidra) and paste the tool output. The same import is at `POST /api/imports/findings` with `format` and `content`. A file can have at most 2 MB and 5,000 results. Imported findings cannot get a proof of fix, because IshAstra did not find them itself.

IshAstra does not run Ghidra. A person uses Ghidra for a binary review and imports the result with format `ghidra`. Send a JSON array, a JSON object with a `findings` array, or JSON lines. Each entry needs a `title` and an `asset`, `binary`, `file` or `target` name. It can also have `severity`, `cwe` (number or `CWE-<n>`), `address` or `function`, `description`, `evidence`, and `remediation`. Imported Ghidra findings keep the binary name and address, so the same finding from a later review matches the earlier one.

## Regulatory controls and incidents

On the **Regulatory Controls** page, an **Auditor link** card creates a read-only link with an expiry for an external auditor. **Revoke all links** stops every auditor link of the workspace at once. Both actions need the right to manage API keys and ask for the second factor where it is required.

On the **Incidents** page, you save a report of a security incident and download a signed HTML draft for your regulator. IshAstra does not send it. Without an explicit `routing` value, critical and high incidents use `immediate` routing and low and medium incidents use `monthly` routing. The API is `POST /api/incidents` and `GET /api/incidents/<id>/report`.

## Backups

```bash
docker compose --profile backup run --rm backup   # with Docker, into the volume ishastra_ishastra-backups
scripts/backup-db.sh /var/backups/ishastra/today.dump   # without Docker
```

Each backup has a `.sha256` file. Automatic backups older than `BACKUP_RETENTION_DAYS` (14) are removed; backups you named yourself are not. With `docker-compose.production.yml` the service `daily-backup` makes one at every start and then every day; `docker compose ps` shows it as unhealthy when the newest is older than 25 hours. Without it, put the first command, or [`examples/cron-backup.sh`](../examples/cron-backup.sh), into cron. The backup contains the tables of IshAstra only. The PostgreSQL tools must have the same major version as the server; the Compose service has, unless you use your own database (`BACKUP_POSTGRES_VERSION`).

Copy backups to another host, and keep `.env` and `secrets/` in a safe place too:

```bash
docker compose --profile backup run --rm -T --entrypoint bash backup -c 'tar -c *' > ishastra-backups.tar
```

**Restore.** This replaces all data of IshAstra in the database. Stop the application first, because it would write its old data back.

```bash
docker compose stop ishastra
docker compose --profile backup run --rm --entrypoint bash backup /scripts/restore-db.sh /backups/<file>.dump --confirm
docker compose up -d
docker compose exec ishastra node scripts/preflight.mjs
```

Without Docker: stop the server, `scripts/restore-db.sh <file> --confirm`, `npm run db:migrate`, start it, `npm run preflight`. Then check the audit log under **Audit Log → Verify log**.

Test it before you need it: `scripts/test-backup-restore.sh --restore-temp` makes a backup and restores it into a temporary database.

## Upgrades

1. Read the changes and the upgrade notes in [CHANGELOG.md](../CHANGELOG.md).
2. Make a backup and copy it to another host.
3. Get the new version, then `docker compose up -d --build` (without Docker: `npm ci --omit=dev`, `npm run db:migrate`, restart).
4. Check `/api/ready` and verify the audit log.

**Going back.** Migrations only go forward. To return to the previous version, restore the backup you made in step 2 and start the old version. Everything recorded in between is lost.

## Monitoring

| What | Where |
|---|---|
| The process runs | `GET /api/health` answers 200 |
| It can work: database reachable, audit log intact | `GET /api/ready` answers 200, otherwise 503. It also answers 503 while the server drains for a stop, so a load balancer takes it out first. It reads the audit log at most once a minute, and less often when that takes more than 3 seconds. |
| The scanner runs | `docker compose ps scanner` shows it as healthy. Without it, a scan fails after 30 seconds with a message, and everything else works. |
| Logs | The container log. With Docker Compose each line is one JSON object (`ISHASTRA_LOG_FORMAT=json`) with `time`, `level`, `component`, `msg` and, for requests, `method`, `path`, `route`, `status`, `duration_ms` and `request_id`. Query strings and secrets are left out. |
| Errors | In the log with `"type":"ishastra_error_event"`. With `ISHASTRA_ERROR_WEBHOOK_URL` they are also sent to that address, without secrets. `GET /api/ops/errors` (administrator) lists the latest. |
| Metrics | `GET /metrics` in Prometheus format, when `ISHASTRA_METRICS_TOKEN` is set |
| Audit log for a SIEM | `GET /api/audit/export?format=ndjson` or `format=cef`, at most the latest 2,000 entries per request |

Also watch disk space, the age of the last backup and the certificate's end date.

**Logs.** Every response carries an `X-Request-ID` header; search the log for that value to find the request and any error it caused. A proxy may send its own `X-Request-ID`, which IshAstra keeps. `ISHASTRA_LOG_LEVEL=debug` adds the health probes; `warn` keeps only problems. `ISHASTRA_LOG_FORMAT=text` gives plain lines, the default outside Docker. Docker keeps 5 files of 10 MB per container; send them to your log system with its Docker driver or agent.

**Metrics.** Set `ISHASTRA_METRICS_TOKEN` (`openssl rand -hex 32`) and restart. Caddy answers 404 for `/metrics` from outside, so scrape the container on the internal network:

```yaml
scrape_configs:
  - job_name: ishastra
    metrics_path: /metrics
    authorization:
      credentials_file: /etc/prometheus/ishastra-token
    static_configs:
      - targets: ["ishastra:3000"]
```

| Metric | Meaning |
|---|---|
| `ishastra_http_requests_total{method,route,status}` | Requests by route and status class (`2xx`, `5xx`, ...) |
| `ishastra_http_request_duration_seconds` | Answer time per route (histogram) |
| `ishastra_http_requests_in_flight`, `ishastra_scan_jobs_running` | Current load |
| `ishastra_errors_recorded_total` | Server errors since start |
| `ishastra_db_pool_connections`, `_idle`, `_waiting` | PostgreSQL pool; `waiting` above 0 for long means `SQL_POOL_MAX` is too small |
| `nodejs_eventloop_delay_p99_seconds`, `process_resident_memory_bytes` | The process is overloaded or leaks memory |

Useful alerts: `/api/ready` not 200 for 2 minutes; `rate(ishastra_http_requests_total{status="5xx"}[5m]) > 0`; `ishastra_db_pool_waiting > 0` for 5 minutes; the event loop delay above 0.5 s.

**Timeouts.** A database statement stops after 60 s (`SQL_STATEMENT_TIMEOUT_MS`). Idle client connections stay open 65 s (`ISHASTRA_KEEPALIVE_TIMEOUT_MS`), longer than Caddy keeps them (30 s), so the proxy never sends a request on a connection that Node just closed. With another proxy, keep its upstream keep-alive below this value. On `SIGTERM` the server stops taking requests, waits up to 4.5 s for running ones, saves its state and exits; Docker gives it 15 s. Scans that were running are picked up again after the next start.

## Lost audit key

`ISHASTRA_AUDIT_HMAC_KEY` seals every audit entry, so it cannot be changed on an existing database: with another value the
server answers 503 and writes nothing. Put the previous value back. If it is lost, stop the application, take a backup, set
the old log aside as the database administrator and start again with the new key:

```sql
CREATE TABLE audit_entries_archive AS TABLE audit_entries;
TRUNCATE audit_entries;
DELETE FROM workspace_state WHERE key = 'audit_head';
```

The last line removes the signed end of the old log. Without it the new log never counts as intact.

The archived entries stay readable, but they can no longer be verified. The secrets of the second factors were encrypted with the old key: everybody switches theirs off with a recovery code, or has it reset as below, and sets it up again.

## Lost second factor

With a recovery code, switch it off under **Settings** and set it up again. Without one, an administrator selects **Reset** under **Settings**, **People with a second factor**. Make sure first who is asking, for example by calling them back. The audit log records the reset. An API key that is older than seven days cannot get a new second factor: create a new key.

If no administrator can sign in with a second factor any more, stop the application and delete the record of one administrator. It is called `admin/` and the e-mail address, or `admin/master-key` for the key from `ISHASTRA_API_KEY`.

```bash
docker compose stop ishastra
docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"' <<'SQL'
DELETE FROM workspace_records WHERE collection = 'mfa_states' AND record_id = 'admin/you@example.com';
SQL
docker compose up -d
```

## Go-live checklist

- [ ] Four different random secrets, stored outside the server too. Start-up refuses equal values in production.
- [ ] `ISHASTRA_TRUST_PROXY` matches your proxy chain (default `1` for Caddy; `0` or `off` only for a direct connection)
- [ ] `npm run preflight` passes without a warning you cannot explain
- [ ] Port 3000 of the server cannot be reached from another computer, except by your own proxy
- [ ] Sign-in limited to your organization, `ISHASTRA_ADMIN_EMAILS` set
- [ ] Your own Firebase project in `firebase-config.json`, only your host name authorized
- [ ] Started with `docker-compose.production.yml`; certificate and redirect to HTTPS checked from outside
- [ ] Each administrator and approver has set up their own second factor and stored the recovery codes safely
- [ ] Scope recorded with the reference of a signed authorization, and approved
- [ ] Old API keys reviewed and revoked
- [ ] `daily-backup` is healthy, its files are copied to another host every day, and a restore was tried
- [ ] Alerts for `/api/ready`, disk space, backups and the certificate
- [ ] Logs collected from the container, and, if you use Prometheus, `ISHASTRA_METRICS_TOKEN` set and the alerts under [Monitoring](#monitoring)
- [ ] One complete run on the real system: sign in, assessment, finding, fix, **Check the fix**, proof checked on `/verify`
- [ ] For regulated data: an independent penetration test
