# IshAstra Runnable Examples

This directory contains copy-ready authorization scope definitions, assessment profile payloads, a self-contained PostgreSQL + IshAstra Docker Compose setup, and end-to-end API walkthrough scripts.

## 0. One-Command Pilot Flow Demo (Zero Setup, Localhost Only)

Run the self-contained end-to-end flow (**approve scope → scan authorized local server → block out-of-scope target with 0 hits → export & verify signed report + tamper detection + audit chain**):

```bash
npm run demo:pilot
# or via the CLI entrypoint:
./bin/ishastra.mjs demo
```

## 1. Local Demo Walkthrough (Against Running Server)

Start IshAstra locally:

```bash
cp .env.example .env
npm install
npm start
```

In a second terminal, run the interactive quickstart demo script against `http://127.0.0.1:3000`:

```bash
npm run demo
```

If you have configured `ISHASTRA_API_KEY` in `.env`, pass it when invoking the demo:

```bash
ISHASTRA_API_KEY=your-secret-key npm run demo
```

The demo script walks through:
1. Checking `/api/health` and `/api/compliance/verify` (`20/20` checks)
2. Loading `examples/scopes/staging-web.scope.json` into the active Scope Gate (`POST /api/scope`)
3. Verifying that allowed hosts pass and out-of-scope hosts are denied (`403`)
4. Launching an assessment (`POST /api/assess`), exporting SARIF 2.1.0, and reading CI gate status
5. Issuing and verifying a vendor Trust Passport (`PASSPORT.*`)
6. Exporting SIEM audit logs (`NDJSON`) and verifying the hash-chained audit trail (`/api/audit/verify`)

## 2. Run with Local PostgreSQL via Docker Compose

To run IshAstra backed by a local PostgreSQL 16 database container:

```bash
docker compose -f examples/docker-compose.postgres.yml up -d --build
docker compose -f examples/docker-compose.postgres.yml exec ishastra \
  npx drizzle-kit push --config=src/db/drizzle.config.ts --force
curl -fsS http://127.0.0.1:3000/api/ready
```

## Directory Contents

| Path | Purpose |
|---|---|
| `examples/scopes/staging-web.scope.json` | Annotated staging scope with wildcard includes, exclusions, and allowed ports |
| `examples/scopes/nepal-bfsi.scope.json` | Regulated Nepal BFSI maintenance-window scope template |
| `examples/profiles/quick-evidence.json` | Fast CI baseline evidence request payload (`15s` budget) |
| `examples/profiles/bfsi-api.json` | API & OpenAPI compliance assessment payload (`25s` budget) |
| `examples/Caddyfile` | Production HTTPS TLS reverse-proxy template forwarding to `127.0.0.1:3000` |
| `examples/docker-compose.postgres.yml` | Self-contained IshAstra + PostgreSQL 16 local stack |
| `examples/scripts/pilot-flow-demo.mjs` | Zero-setup localhost end-to-end pilot flow demo (`npm run demo:pilot`) |
| `examples/scripts/quickstart-demo.mjs` | Zero-dependency Node.js 22 walkthrough script (`npm run demo`) |
