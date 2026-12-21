# Air-Gapped Installation (Offline Node.js 22 + PostgreSQL)

Deploy IshAstra `4.0.2` in disconnected banking or regulated environments using exported Docker container images (`ishastra:4.0.2` and `postgres:16-alpine`).

## 1. Export & Verify Images on Connected Build Host

```bash
docker build -t ishastra:4.0.2 .
docker pull postgres:16-alpine
docker save ishastra:4.0.2 postgres:16-alpine -o ishastra-offline-images.tar
sha256sum ishastra-offline-images.tar > ishastra-offline-images.tar.sha256
```

Transfer the repository snapshot (`examples/docker-compose.postgres.yml`, `.env.example`, and your authorized `scope.json`), the `.tar` archive, and `.sha256` file to the air-gapped host.

## 2. Load & Configure Offline

```bash
sha256sum -c ishastra-offline-images.tar.sha256
docker load -i ishastra-offline-images.tar
cp .env.example .env
chmod 600 .env
```

Set strong local `ISHASTRA_*` signing keys, `SQL_*` credentials, and your approved `ISHASTRA_SCOPE_FILE` in `.env` (leave Firebase client config empty or omit Google Sign-In if internet OAuth endpoints are unreachable; use Bearer API keys + TOTP MFA offline).

## 3. Start & Verify Offline Readiness

```bash
docker compose -f examples/docker-compose.postgres.yml up -d --pull never
curl -fsS http://127.0.0.1:3000/api/health
curl -fsS http://127.0.0.1:3000/api/ready
```

Confirm `"storage": "postgresql"` and `"audit_chain": true`. Offline commercial licensing uses `lib/licensing.js` (`ISHA.*` HMAC keys) with zero external license server calls.
