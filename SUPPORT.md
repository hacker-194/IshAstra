# Support

IshAstra is an open-source Apache-2.0 project maintained on a best-effort community basis unless covered by an independent commercial partner agreement.

## Where to Get Help

| Topic | Channel |
|---|---|
| Usage questions, bug reports, feature requests | [GitHub Issues](https://github.com/hacker-194/IshAstra/issues) |
| Architecture & community discussions | [GitHub Discussions](https://github.com/hacker-194/IshAstra/discussions) |
| Security vulnerabilities | **Private advisory only:** <https://github.com/hacker-194/IshAstra/security/advisories/new> |
| Contributing guidelines | [CONTRIBUTING.md](CONTRIBUTING.md) and [GOVERNANCE.md](GOVERNANCE.md) |

## Before Opening an Issue

- Check [README.md](README.md), [CLAIMS.md](CLAIMS.md), and [DEPLOYMENT.md](DEPLOYMENT.md).
- Include your Node.js version (`node -v`), operating system / Docker image tag, `npm run preflight` status (with secrets redacted), and storage mode (`in-memory` or `postgresql` from `/api/ready`).
- Include reproduction steps, expected vs. actual HTTP response or console error, and redact all API keys, secrets, target hostnames, and customer data.

## Supported Environment

- **IshAstra:** `4.0.2`
- **Runtime:** Node.js `22+` (22 LTS and 24 tested; Linux and Alpine container tested; macOS/Windows best-effort)
- **Database:** PostgreSQL `15+` / Cloud SQL (or built-in in-memory preview mode)

## Out of Scope / Not Supported

- Assessing targets without written owner authorization ([ACCEPTABLE_USE.md](ACCEPTABLE_USE.md)).
- Recovering lost audit chains, offline signed tokens, or database rows deleted without an off-host backup or fixed signing secret.
