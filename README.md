# IshAstra

Self-contained, Docker-deployable security and trust assessment platform for authorized targets.

This repo is configured for a supervised pilot deploy with a local TLS reverse proxy
and PostgreSQL-backed audit trail. It is not yet a public production deployment.

## What is wired in this version

- Docker Compose stack: PostgreSQL 16, IshAstra app on Node 22 Alpine, Caddy TLS
  reverse proxy.
- Local TLS with Caddy `tls internal` for `https://localhost`.
- `.env` filled with placeholder operational secrets and DB wiring.
- Database migration applied, API health/ready/compliance/audit verified through
  the Caddy proxy.
- Security headers served from the app and preserved through the proxy.

## Listener binding

- App: `127.0.0.1:3000`
- Caddy TLS: `127.0.0.1:443`
- PostgreSQL internal only on the compose network

## Smoke test

```bash
 docker compose up -d
 docker compose exec ishastra npm run db:migrate
 curl -fsSk https://localhost/api/health
 curl -fsSk https://localhost/api/ready
 curl -fsSk -H "Authorization: Bearer $(awk -F= '/^ISHASTRA_API_KEY=/{print $2}' .env)" \
      https://localhost/api/compliance/verify
 curl -fsSk -H "Authorization: Bearer $(awk -F= '/^ISHASTRA_API_KEY=/{print $2}' .env)" \
      https://localhost/api/audit/verify
```

## To go from pilot to public production

- Real owned domain with DNS and inbound ports 80/443.
- Use the production overlay for automatic public TLS:
  `ISHASTRA_DOMAIN=security.example.com docker compose -f docker-compose.yml -f docker-compose.production.yml up -d --build`
- Configure scope file, allowed emails/domains, approval gates, and `ISHASTRA_BASE_URL`.
- Rotate all placeholder secrets.
- Enable MFA and configure the real OAuth/email allowlist you use.
- Set up off-host backups, restore testing, and monitoring.
- Complete the independent penetration test before handling regulated production data.

See [DEPLOYMENT.md](DEPLOYMENT.md#public-production-tls-deployment) for the full steps.

## Environment

See `.env.example` for the template. `.env` is gitignored and filled locally.

## Remote

Remote origin: `https://github.com/hacker-194/IshAstra.git`
Branch: `main`

This session's push to GitHub was not completed because there is no authorized
GitHub access from the environment that built the stack.
