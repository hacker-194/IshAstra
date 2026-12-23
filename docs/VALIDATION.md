# Validation notes

This is a supervised lab, not an independent public security review.

## What is green in this session

- Docker Compose stack starts cleanly with `ishastra-postgres`, `ishastra-app`, and
  `ishastra-caddy`.
- `ishastra-app` is reachable at `127.0.0.1:3000` and at `https://localhost` through
  the Caddy TLS reverse proxy.
- `/api/health` returns `healthy` with `version 4.0.2` through the proxy.
- `/api/ready` returns `ready: true` with PostgreSQL storage and audit chain through
  the proxy.
- `/api/compliance/verify` returns `valid: true`, 20 checks, 20 passed, 0 failed
  through the proxy.
- `/api/audit/verify` returns `valid: true` from PostgreSQL genesis through the proxy.
- Caddy serves a self-signed `localhost` certificate for `https://localhost`.
- Response headers include:
  - `strict-transport-security`
  - `x-frame-options: DENY`
  - `referrer-policy: strict-origin-when-cross-origin`
  - `content-security-policy`
  - `permissions-policy`
  - `x-content-type-options: nosniff`
  - `cache-control: no-store`

## How this is meant to be validated further

- Authorized live checks against targets you own or have explicit permission to assess.
- Run the compliance and audit endpoints as part of your deploy verification, not as a
  substitute for an independent review.
- Before public production: real domain, real TLS, real secrets, configured scope,
  enabled MFA, configured OAuth/email allowlist, backup profile, and monitoring.

## Local-only caveat

This stack binds to loopback only and uses `tls internal`. It is suitable for a
supervised pilot and demo flow, not for a public service.

## GitHub push gap

The repo is configured for `https://github.com/hacker-194/IshAstra.git` on `main`.
The pushes in this session were not completed because there is no authorized GitHub
access from the environment that ran this stack. That is a push problem, not a deploy
problem for the local stack itself.
