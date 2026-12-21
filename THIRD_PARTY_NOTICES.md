# Third-Party Notices

IshAstra itself is licensed under the **Apache License 2.0** (see [LICENSE](LICENSE)). This application uses and, when distributed as a container image, packages third-party open-source dependencies under their respective licenses. This document is an informational summary, not legal advice.

## Node.js Dependencies (`package.json`)

| Package | Role | License |
|---|---|---|
| `express` | HTTP server & REST routing | MIT |
| `drizzle-orm` | Type-safe PostgreSQL query builder & schema | Apache-2.0 |
| `pg` | PostgreSQL client & connection pool | MIT |
| `dotenv` | Environment variable loading from `.env` | BSD-2-Clause |
| `firebase` | Browser Firebase Authentication SDK (via CDN/NPM) | Apache-2.0 |
| `firebase-admin` | Server-side Firebase ID token verification | Apache-2.0 |
| `tsx` | Node.js TypeScript/ESM execution runtime | MIT |
| `drizzle-kit` | Database schema push & migration tooling | MIT |
| `@types/pg` | TypeScript definitions for `pg` | MIT |

CI checks production dependencies in `.github/workflows/security-scan.yml` to verify permissive license compatibility.

## Container Image

The production `Dockerfile` is built on `node:22-alpine`. Alpine Linux base packages and musl libc are governed by their respective upstream open-source licenses inside `/lib/apk/db/installed` and Alpine repositories.

## Names and Trademarks

Node.js, Express, PostgreSQL, Google Cloud SQL, Firebase, Docker, Nmap, Nuclei, Nikto, SQLMap, and regulatory framework acronyms (NTA, NRB, MAS, BNM, OJK, BSP, BOT, RBI, CERT-In, SEBI) remain trademarks or official identifiers of their respective owners and authorities. See [NOTICE](NOTICE).
