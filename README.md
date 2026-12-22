# IshAstra

IshAstra is an authorization-first security assessment, audit-evidence, and supply-chain Trust Passport platform for Nepal and Asia. It runs on Node.js 22, Express 5, PostgreSQL (Drizzle ORM), and Firebase Google Sign-In.

> **Status:** 4.0.2 beta. No third-party security audit, SOC 2, ISO 27001, or PCI DSS certification yet. See [CLAIMS.md](CLAIMS.md) before regulated production use.

## Capabilities

- **Scope Gate** — Default-deny validation of scheme, hostname, wildcard includes/excludes, and allowed ports before an assessment starts.
- **PostgreSQL persistence** — Drizzle ORM schema for users, workspace state, records, audit entries, and revoked permits. Falls back to in-memory preview storage when `SQL_*` variables are unset.
- **Authentication and access control** — Firebase Google Sign-In, Bearer API keys stored as SHA-256 hashes, per-workspace RFC 6238 TOTP MFA, and workspace isolation.
- **Audit trail and evidence** — Hash-chained audit log, signed evidence bundles, offline verification, and NDJSON/CEF export for SIEM tools.
- **Compliance mapping** — Nepal and Asia framework crosswalks with Bikram Sambat dates and an automated `20/20` registry check.
- **Trust Passport and permits** — Signed vendor readiness cards, emergency roll-call dossiers, and time-boxed Safe-Harbor testing permits with instant revocation.
- **PTaaS and licensing** — Review queue with retest credits, commercial tiers, offline license keys, and partner records.

## Quick start

Requires Node.js 20+ (Node.js 22 recommended).

```bash
cp .env.example .env
npm install
npm run lint
npm test
npm start
```

Open `http://localhost:3000`.

If `SQL_*` variables and `ISHASTRA_API_KEY` stay empty, the app runs in single-user local preview mode with in-memory storage. For PostgreSQL:

```bash
npx drizzle-kit push --config=src/db/drizzle.config.ts --force
npm run preflight
```

Set production secrets and database values in `.env`. `npm run preflight` checks secrets, SQL settings, PostgreSQL tables, Firebase config, and the scope file. Use `-- --allow-insecure` only for local preview.

The example walkthrough runs against a local server:

```bash
npm run demo
```

## Docker

```bash
docker build -t ishastra:4.0.2 .
docker run -p 3000:3000 --env-file .env ishastra:4.0.2
```

Or run the local PostgreSQL stack:

```bash
docker compose -f examples/docker-compose.postgres.yml up -d --build
curl -fsS http://localhost:3000/api/ready
```

See [DEPLOYMENT.md](DEPLOYMENT.md) for production setup, backups, and go-live checks.

## Project layout

| Path | Role |
|---|---|
| `server.js` | Express API, auth/MFA middleware, Scope Gate enforcement, evidence and dossier routes |
| `lib/scope_gate.js`, `lib/ssrf_guard.js` | Scope matching and SSRF-safe outbound checks |
| `lib/adapters.js`, `lib/scanner.js` | Assessment profiles, built-in checks, optional external tools, SARIF and CI summaries |
| `lib/compliance.js` | Compliance frameworks, Bikram Sambat formatting, and registry verifier |
| `lib/audit_chain.js` | Hash-chained audit trail and SIEM formatters |
| `lib/mfa.js`, `lib/permissions.js`, `lib/rate_limit.js` | TOTP MFA, RBAC/plan rules, and rate limiting |
| `lib/licensing.js`, `lib/trust_network.js` | Plans, licenses, Trust Passports, roll-calls, and permits |
| `src/db/`, `src/lib/` | PostgreSQL schema/store and Firebase Admin setup |
| `public/` | Bilingual English/Nepali SPA, styles, and browser auth |
| `examples/`, `tests/` | Runnable scope/profile samples, demo script, and Node.js test suite |

## Security and limitations

- Scope checks are authorization controls, not a substitute for written permission and legal review. Use only against systems you are authorized to assess.
- Built-in live checks cover HTTP/TLS headers, exposure paths, same-origin links, OpenAPI discovery, and TCP connect/banner on allowed ports.
- Authz differential, SSRF-OOB, dynamic validation, mobile manifest, and cloud config checks are not implemented. Jobs with unavailable checks are marked `partial`.
- External scanners (`nmap`, `nuclei`, `nikto`, `sqlmap`) run only when installed and enabled. Disable them with `ISHASTRA_EXTERNAL_SCANNERS=0`.
- Outbound webhook, Slack, Jira, and GitLab delivery is not implemented; integrations are configuration previews. SIEM audit export works.
- Live payment gateway settlement is external. Order records and signed offline licenses work without merchant credentials.
- The baseline is a single-writer Node.js/PostgreSQL deployment with TLS terminated at a reverse proxy.

## Documentation

| Guide | Description |
|---|---|
| [Claims and verification](CLAIMS.md) | Implemented controls, partial areas, and external requirements |
| [Architecture](ARCHITECTURE.md) | Runtime components and data flow |
| [Deployment](DEPLOYMENT.md) | Environment setup, PostgreSQL, Docker, backups, and go-live checks |
| [Security policy](SECURITY.md) | Vulnerability disclosure and operator controls |
| [Contributing](CONTRIBUTING.md) | Local development, tests, and commit rules |
| [Examples](examples/README.md) | Scope samples, profiles, Compose stack, and demo walkthrough |
| [Governance](GOVERNANCE.md) | Roles, reviews, and release rules |
| [Roadmap](ROADMAP.md) | Current status and planned work |
| [Terms of service](docs/legal/terms.md) | Operator responsibilities and license summary |
| [Privacy policy](docs/legal/privacy.md) | Data handling and telemetry summary |

## License

Apache License 2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Use only with explicit written authorization under [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md).
