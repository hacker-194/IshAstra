# Governance

IshAstra is governed transparently so contributors, auditors, and pilot organizations understand how architectural, security, and release decisions are made.

## Roles

| Role | Responsibilities | How Assigned |
|---|---|---|
| **Contributor** | Open issues and pull requests with DCO sign-off ([DCO](DCO)) | Any contributor signing commits (`git commit -s`) |
| **Reviewer** | Review pull requests in assigned areas | Invited by maintainers after consistent, high-quality contributions |
| **Maintainer** | Merge PRs, cut releases, manage advisories & signing processes | Recorded in [MAINTAINERS.md](MAINTAINERS.md) |

## Decision Principles

- **Default-Deny Authorization First**: Changes touching `checkScopeGate()`, `validateExternalUrl()`, `runSafeHeaderProbe()`, `runSafeHttpGet()`, `lib/egress_proxy.js`, `lib/network_guard.js`, `lib/scanner.js`, auth middleware (`server.js`), or persistence boundaries (`src/db/store.ts`) require explicit maintainer review and verification tests.
- **Honest Claims**: No capability is marked `IMPLEMENTED` in [CLAIMS.md](CLAIMS.md) or [README.md](README.md) unless working code and verification checks exist in the repository.
- **Scope Discipline**: IshAstra focuses on authorized assessment orchestration, compliance evidence, vendor Trust Passports, emergency roll-calls, and Safe-Harbor testing permits.

## Pull Request & Release Gates

1. Every commit carries a DCO `Signed-off-by` line (`git commit -s`).
2. `npm run lint`, `npm test`, CI smoke tests, CodeQL, Hadolint, Docker Compose validation, and secret/license checks must pass.
3. Package version in `package.json`, `CHANGELOG.md`, and `server.js` stay synchronized on releases.

## Security Vulnerability Handling

Never report vulnerabilities in public issues. Follow [SECURITY.md](SECURITY.md) using GitHub Private Security Advisories.

## Code of Conduct & Acceptable Use

- Community participation follows [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Software usage is restricted strictly to authorized systems under [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md).

## Licensing & Sustainability

The core codebase in this repository is licensed under **Apache-2.0** ([LICENSE](LICENSE)). Commercial deployment tiers, partner white-labeling, offline license signing (`lib/licensing.js`), and PTaaS review workflows are built transparently into the platform to support regulated BFSI, telecom, and partner deployments.

---

*Last updated: 2026-12-22*