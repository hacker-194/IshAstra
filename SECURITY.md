# Security policy

## Report a vulnerability

Please do not open a public issue. Write a private report at <https://github.com/hacker-194/IshAstra/security/advisories/new> with:

- the affected route or file and the version or commit,
- what an attacker gains,
- the steps to reproduce it.

Test only on an installation you own or may test.

| Step | Target |
|---|---|
| We confirm that we received it | 5 business days |
| We tell you our assessment | 10 business days |
| Fix or documented mitigation for high and critical issues | 90 days |

You are named in the advisory unless you prefer not to be. We will not take legal action against research that follows this policy. There is no paid bounty.

## Supported versions

The latest release and the `main` branch get security fixes. Older versions do not.

## In scope

Everything in this repository: server, dashboard, command line tool, scripts, container image, Compose files and workflows. Especially valuable are ways to

- scan a target outside its scope, or reach an internal address,
- read or change records of another workspace,
- act with more rights than a role has, or without the second factor,
- change the audit log or a signed document without it being noticed.

Not in scope: denial of service by sheer load, the configuration of your own proxy, DNS or cloud, and the routes that are public on purpose (`/api/health`, `/api/ready`, `/api/auth/client-config`, `/api/public/…`, `/api/reports/executive/verify`, `/verify` and auditor links).

## More

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how scope, network, audit log and roles work
- [docs/CLAIMS.md](docs/CLAIMS.md#known-limits): known limits
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#go-live-checklist): how to run it safely
- [docs/PENTEST_READINESS.md](docs/PENTEST_READINESS.md): how to prepare and scope a penetration test
