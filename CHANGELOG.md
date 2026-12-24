# Changelog

## Unreleased

### Before you upgrade from 4.0.2

- Make a backup and copy it to another host. A migration removes stored integration tokens and settings that nothing used. This cannot be undone without the backup.
- Docker Compose 2.24.4 or newer is needed. The container now applies migrations itself at every start.
- Run `npm run preflight`: it checks settings that earlier versions accepted silently, such as an expired scope file.
- Review the API keys under **Settings**. Keys never expired, and earlier versions did not say so.
- `ISHASTRA_AUDIT_HMAC_KEY` must stay the same. With another key the server refuses to work on an existing audit log.
- Evidence bundles and control bundles must be exported again where a control definition changed. Trust Passports keep the old tier name in their token until they are refreshed.
- Findings imported from Nuclei, ZAP or SARIF files get a more precise identity. The first import of the same file creates new entries once.

### Added

- Ten built-in checks that run inside the scope, and optional `nmap`, `nuclei`, `nikto` and `sqlmap`.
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

- The dashboard was rebuilt. It shows only what the server knows, works on phones and with the keyboard, and has a dark theme.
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

- Organizations and teams, the Integrations page, retest credits, and the routes `/api/assessments`, `/remediation`, `/api/evidence/verify/offline` and `/auth/logout`.
- `scripts/egress-firewall.sh`. If you had applied it, remove its rules:
  `iptables -D OUTPUT -m owner --uid-owner 1000 -j ISHASTRA_EGRESS; iptables -F ISHASTRA_EGRESS; iptables -X ISHASTRA_EGRESS`
- The setting `GOOGLE_APPLICATION_CREDENTIALS`. Google sign-in needs no service account.
- Example scopes and profiles. [`scope.example.json`](scope.example.json) is the template.

### Fixed

- A second factor could be replaced or switched off with only an API key.
- Redirects and names with several addresses could lead a scan out of its scope.
- External scanners received the server's environment with all of its secrets.
- With several servers, a key revoked on one could still be used on another.
- Audit entries and records could be lost when the database was briefly unreachable or two servers wrote at the same time.
- Resolved findings that appear again are opened again.
- Bikram Sambat dates follow the published Nepali calendar from 2070 to 2083 BS instead of an approximation. Dates outside that range show no Nepali date.
- The compliance self-check endpoint `/api/compliance/verify` and the local pilot-flow demo script were removed.
- The public HTTPS stack published port 443 twice and did not start.

## 4.0.2 (2026-12-18)

- First public beta: scope gate, hash-chained audit log, signed evidence bundles, Trust Passports, testing permits and compliance mapping.
