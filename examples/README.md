# Examples

| File | Purpose |
|---|---|
| [`scripts/pilot-flow-demo.mjs`](scripts/pilot-flow-demo.mjs) | `npm run demo`: starts a server and a test target on this computer, scans it, shows that a target outside the scope is refused, and verifies the signed evidence and the audit log. Needs no settings. |
| [`Caddyfile`](Caddyfile) | HTTPS on `https://localhost`, used by `docker-compose.yml` |
| [`Caddyfile.production`](Caddyfile.production) | HTTPS with a public certificate, used by `docker-compose.production.yml` |
| [`cron-backup.sh`](cron-backup.sh) | Daily database backup for an installation without Docker |
| [`../scope.example.json`](../scope.example.json) | Template for a scope file. Replace every placeholder, also the end date. |
