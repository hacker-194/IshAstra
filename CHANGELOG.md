# Changelog

## Unreleased — 2026-12-23

### Added

- Production config guard (`lib/config.js`), `npm run preflight` (with `firebase-config.json` match check and live PostgreSQL table verification), native env loading, and `SQL_PORT` / `SQL_SSL` support.
- Ten live, non-destructive, scope-gated built-in checks (`ishastra-http`, `ishastra-crawl`, `ishastra-git-exposure`, `ishastra-openapi`, `ishastra-authz`, `ishastra-ssrf-oob`, `ishastra-dynamic-validation`, `ishastra-mobile`, `ishastra-cloud-config`, `ishastra-tcp`) plus optional proxy-routed `nmap`, `nuclei`, `nikto`, and `sqlmap` runners.
- Runtime network policy guard (`lib/network_guard.js`, `lib/network_guard_preload.mjs`) and scoped HTTP/CONNECT egress proxy (`lib/egress_proxy.js`) blocking out-of-scope destinations and redirects with `403`.
- Restart-surviving durable job queue (`lib/job_queue.js`) with live cancellation (`AbortController`), scope/revocation revalidation on restart, and fail-closed assessment audit gating (`503`).
- PostgreSQL multi-replica safety helpers: transactional audit chaining (`pg_advisory_xact_lock`), atomic queued-job claiming (`tryClaimQueuedJob`), and scheduler advisory locking (`withSchedulerLock`).
- CLI entrypoint (`bin/ishastra.mjs`), zero-setup localhost pilot flow demo (`npm run demo:pilot`), and canonical-JSON HMAC-signed executive audit reports (`lib/executive_report.js`, `POST /api/reports/executive/verify`).
- Release packaging: GitHub Release attaches the npm tarball (`ishastra-4.0.2.tgz`), source archive, and `SHA256SUMS`.
- Operations templates: `scripts/backup-db.sh`, `scripts/restore-db.sh`, `scripts/egress-firewall.sh`, and `examples/Caddyfile`.
- Per-workspace scopes, hashed API keys, plan-tier limits, tenant isolation, and per-workspace RFC 6238 TOTP MFA state.
- Clause-level NRB CRG 2023 and NTA Byelaw 2077 control attestation with signed control bundles, read-only time-limited Auditor Portal (``/api/controls/auditor/*``), regulatory posture score and drift alerts (``/api/posture``, ``/api/drift``), NRB incident report drafts (``/api/incidents``), and evidence reuse crosswalk, plus a **Regulatory Controls** dashboard view.
- Restored the full ``public/styles.css`` styling (previously truncated to 17 lines) and fixed mobile toolbar overflow.
- Security headers (Content-Security-Policy, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP, nosniff, and HSTS on HTTPS/production responses) and SEO routes/metadata.
- Redirect-safe live checks: HTTP probes and built-in adapters now follow redirects (for example HTTP to HTTPS) and re-check every hop against the Scope Gate and SSRF guard. Added exposure probes for Dockerfile, docker-compose.yml, package.json, and phpinfo.php, plus null-origin CORS detection.
- Validation guide (`docs/VALIDATION.md`) and local OWASP lab scope (`examples/scopes/local-owasp-labs.scope.json`).
- Anti-bot challenge detection in `runSafeHeaderProbe` for Vercel, Cloudflare, and AWS WAF. Challenge responses return `challenge_blocked`, skip remaining adapters without scoring challenge headers or creating false header findings, and show a clear verdict and UI badge.
- Expanded `node:test` unit, security, network-containment, restart-recovery, and HTTP integration test suite (70 tests, including end-to-end regulatory controls coverage).

### Changed

- External scanner binaries (`nmap`, `nuclei`, `nikto`, `sqlmap`) stay disabled unless `ISHASTRA_EXTERNAL_SCANNERS=1` (or `true`/`on`/`yes`), matching the documentation. `api-deep` now uses built-in checks only so it completes without optional binaries.
- Removed leftover non-production preview CSP frame exceptions and the unused Firestore config field. Renamed the Firebase web config to `firebase-config.json`.
- Hardened `.github/workflows/security-gate.yml` (removed hardcoded third-party URL, enforced required CI secrets, switched payload construction to `jq -n`, and validated SARIF output before upload).
- Rebuilt the UI styles, mobile metric cards, empty states, mobile menus, and modals.
- Removed unused/duplicate files (`dist/`, root `favicon.ico`, `bun.lock`, `.markdownlint.json`, unreferenced brochure assets, duplicate `examples/docker-compose.postgres.yml`, dead `scripts/browser-smoke.mjs`, and unused `src/db/drizzle.config.ts`), dropped the unused `drizzle-kit` dev dependency, and consolidated migrations on `npm run db:migrate`.
- Aligned root, legal, contributor, and operational docs with current runtime behavior and known limits.

### Fixed

- Authz endpoint check now requires a JSON response, so SPA HTML fallback pages are no longer reported as exposed admin endpoints.
- Probe loops in `lib/scanner.js` now report `unreachable` instead of falsely reporting `ok` / `completed` when zero HTTP probes reach the target.
- `runSafeHttpGet` extra header handling strips forbidden overrides (`Host`, `Connection`, `Content-Length`, CRLF) to prevent smuggling.
- `POST /api/scope` expiry persistence, `Dockerfile` inclusion of `firebase-config.json`, schedule execution crash, and tenant overview/credit isolation.
- Database hydration, monotonic audit sequence startup, modal close/cancel validation, mobile menu `aria-expanded` state, and DNS pinning for outbound probes.

## 4.0.2 — 2026-12-18

- Initial public beta: Scope Gate, hash-chained audit trail, signed evidence bundles, RBAC organizations, Trust Passports, Safe-Harbor permits, and compliance crosswalks.
