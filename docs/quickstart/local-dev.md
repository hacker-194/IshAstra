# Local Development Guide

This guide covers running IshAstra locally in either **in-memory preview mode** or **PostgreSQL-backed development mode**.

## 1. Install Dependencies

Requires **Node.js 22** (or 20+) and `npm`:

```bash
cp .env.example .env
npm install
```

## 2. Mode A — Zero-Database Local Preview

Leave `SQL_HOST`, `SQL_DB_NAME`, `SQL_USER`, `SQL_PASSWORD`, and `ISHASTRA_API_KEY` empty in `.env`. Start the development server:

```bash
npm run dev
```

Open `http://127.0.0.1:3000`. Sample Trust Passport and Roll-Call records load in memory clearly tagged as **Sample**.

## 3. Mode B — Local PostgreSQL + Auth Mode

Set your PostgreSQL connection parameters in `.env`:

```env
PORT=3000
NODE_ENV=development
ISHASTRA_API_KEY=replace-with-local-api-key
ISHASTRA_AUDIT_HMAC_KEY=replace-with-32-byte-hex
ISHASTRA_BUNDLE_SECRET=replace-with-32-byte-hex
ISHASTRA_LICENSE_SECRET=replace-with-32-byte-hex
ISHASTRA_PASSPORT_SECRET=replace-with-32-byte-hex

SQL_HOST=127.0.0.1
SQL_DB_NAME=ishastra
SQL_USER=ishastra_app
SQL_PASSWORD=replace-with-app-password
SQL_ADMIN_USER=postgres
SQL_ADMIN_PASSWORD=replace-with-admin-password
```

Push the Drizzle ORM schema (`src/db/schema.ts`) and start the server:

```bash
npx drizzle-kit push --config=src/db/drizzle.config.ts --force
npm run dev
```

Verify runtime readiness:

```bash
curl -fsS http://127.0.0.1:3000/api/health
curl -fsS http://127.0.0.1:3000/api/ready
```

## 4. Local Docker Compose Stack

```bash
docker compose config --quiet
docker compose up -d --build
curl -fsS http://127.0.0.1:3000/api/health
```

## 5. Quality Checks

```bash
npm run lint
npm run build
```

## Related

- [Production Deployment](production.md)
- [API Authentication](../api/authentication.md)
