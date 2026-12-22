# Changelog

## Unreleased — 2026-12-22

### Added

- Production config guard (`lib/config.js`), `npm run preflight` (with `firebase-applet-config.json` match check and live PostgreSQL table verification), native env loading, and `SQL_PORT` / `SQL_SSL` support.
- Ten live, non-destructive, scope-gated built-in checks (`ishastra-http`, `ishastra-crawl`, `ishastra-git-exposure`, `ishastra-openapi`, `ishastra-authz`, `ishastra-ssrf-oob`, `ishastra-dynamic-validation`, `ishastra-mobile`, `ishastra-cloud-config`, `ishastra-tcp`) plus optional proxy-routed `nmap`, `nuclei`, `nikto`, and `sqlmap` runners.
- Runtime network policy guard (`lib/network_guard.js`, `lib/network_guard_preload.mjs`) and scoped HTTP/CONNECT egress proxy (`lib/egress_proxy.js`) blocking out-of-scope destinations and redirects with `403`.
- Restart-surviving durable job queue (`lib/job_queue.js`) with live cancellation (`AbortController`), scope/revocation revalidation on restart, and fail-closed assessment audit gating (`503`).
- PostgreSQL multi-replica safety helpers: transactional audit chaining (`pg_advisory_xact_lock`), atomic queued-job claiming (`tryClaimQueuedJob`), and scheduler advisory locking (`withSchedulerLock`).
- CLI entrypoint (`bin/ishastra.mjs`), zero-setup localhost pilot flow demo (`npm run demo:pilot`), and canonical-JSON HMAC-signed executive audit reports (`lib/executive_report.js`, `POST /api/reports/executive/verify`).
- Operations templates: `scripts/backup-db.sh`, `scripts/restore-db.sh`, `scripts/egress-firewall.sh`, and `examples/Caddyfile`.
- Per-workspace scopes, hashed API keys, plan-tier limits, tenant isolation, and per-workspace RFC 6238 TOTP MFA state.
- Security headers (Content-Security-Policy, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP, nosniff, and HSTS on HTTPS/production responses) and SEO routes/metadata.
- Expanded `node:test` unit, security, network-containment, restart-recovery, and HTTP integration test suite (47 tests).

### Changed

- Hardened `.github/workflows/security-gate.yml` (removed hardcoded third-party URL, enforced required CI secrets, switched payload construction to `jq -n`, and validated SARIF output before upload).
- Rebuilt the UI with a warm editorial style, compact mobile metric cards, clear empty states, and improved mobile menus and modals.
- Removed unused/duplicate files (`dist/`, root `favicon.ico`, `bun.lock`, `.markdownlint.json`, unreferenced brochure assets) and moved `drizzle-kit` to dev dependencies.
- Aligned all root, legal, contributor, and operational docs with actual runtime behavior and honest limits.

### Fixed

- Probe loops in `lib/scanner.js` now report `unreachable` instead of falsely reporting `ok` / `completed` when zero HTTP probes reach the target.
- `runSafeHttpGet` extra header handling strips forbidden overrides (`Host`, `Connection`, `Content-Length`, CRLF) to prevent smuggling.
- `POST /api/scope` expiry persistence, `Dockerfile` inclusion of `firebase-applet-config.json`, schedule execution crash, and tenant overview/credit isolation.
- Database hydration, monotonic audit sequence startup, modal close/cancel validation, mobile menu `aria-expanded` state, and DNS pinning for outbound probes.

## 4.0.2 — 2026-12-18

- Initial public beta: Scope Gate, hash-chained audit trail, signed evidence bundles, RBAC organizations, Trust Passports, Safe-Harbor permits, and compliance crosswalks.
