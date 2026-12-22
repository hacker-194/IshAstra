# Changelog

## Unreleased — 2026-12-22

### Added

- Production config guard, `npm run preflight`, native env loading, and `SQL_PORT` / `SQL_SSL` support.
- Live scope-gated checks for headers, exposure paths, links, OpenAPI, and allowed-port TCP banners; optional `nmap`, `nuclei`, `nikto`, and `sqlmap` runners.
- Per-workspace scopes, hashed API keys, plan-tier limits, tenant isolation, and per-workspace MFA state.
- Security headers: Content-Security-Policy, X-Frame-Options, and HSTS on HTTPS/production responses.
- SEO routes and metadata: canonical URL, Open Graph/Twitter tags, JSON-LD, `/robots.txt`, `/sitemap.xml`, and social preview image.
- Unit, security, and HTTP integration tests.

### Changed

- Rebuilt the UI with a warm editorial style, compact mobile metric cards, clear empty states, and better mobile menus and modals.
- Removed unused `firebase` and `dotenv` dependencies and moved `drizzle-kit` to dev dependencies.
- Shared duplicate security helpers and removed unused exports and stubs.
- Replaced setup docs with concise root guides and legal pages.

### Fixed

- Database hydration and monotonic audit sequence startup.
- Modal close and cancel buttons blocked by required fields.
- Mobile menu `aria-expanded` / overlay state and empty tables on small screens.
- Assessment adapters no longer report fake `ok` results for unavailable checks.
- DNS pinning for outbound header probes.

## 4.0.2 — 2026-12-18

- Initial public beta: Scope Gate, hash-chained audit trail, signed evidence bundles, RBAC organizations, Trust Passports, Safe-Harbor permits, and compliance crosswalks.
