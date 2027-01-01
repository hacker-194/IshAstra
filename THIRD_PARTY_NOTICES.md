# Third-Party Notices

IshAstra itself is licensed under the **GNU Affero General Public License 3.0** (see [LICENSE](LICENSE)), except for the folder `ee/`, which has the **PolyForm Small Business License 1.0.0** (see [ee/LICENSE](ee/LICENSE)). This application uses and, when distributed as a container image, packages third-party open-source dependencies under their respective licenses. This document is an informational summary, not legal advice.

## Node.js Dependencies (`package.json`)

| Package | Role | License |
|---|---|---|
| `express` | HTTP server & REST routing | MIT |
| `drizzle-orm` | Type-safe PostgreSQL query builder & schema | Apache-2.0 |
| `pg` | PostgreSQL client & connection pool | MIT |
| `firebase-admin` | Server-side Firebase ID token verification | Apache-2.0 |
| `tsx` | Node.js TypeScript/ESM execution runtime | MIT |
| `@modelcontextprotocol/sdk` | MCP server | MIT |
| `zod` | Input checks of the MCP server | MIT |

CI (`.github/workflows/security.yml`) blocks pull requests that add listed copyleft licenses and warns about others outside a permissive list.

## Container image

The production `Dockerfile` is built on `node:22-alpine`. Alpine Linux base packages and musl libc are governed by their respective upstream open-source licenses inside `/lib/apk/db/installed` and Alpine repositories.

The published image also contains `nuclei` with its templates. An image that you build with `ISHASTRA_EXTERNAL_SCANNERS=1` contains all of these programs, unchanged, installed by `scripts/install-scanners.sh`. IshAstra starts them as separate programs. The licenses of `nmap`, `nikto` and `sqlmap` limit how they may be passed on with another product. Read them before you pass such an image on or offer it as a service.

| Program | License |
|---|---|
| `nmap` and its scripts | Nmap Public Source License |
| `nikto` | GPL-3.0 (program); its test database has its own terms |
| `nuclei` and `nuclei-templates` | MIT |
| `sqlmap` | GPL-2.0-or-later, with clarifications by its authors |

## Names and Trademarks

Node.js, Express, PostgreSQL, Google Cloud SQL, Firebase, Docker, Nmap, Nuclei, Nikto, SQLMap, and regulatory framework acronyms (NTA, NRB, MAS, BNM, OJK, BSP, BOT, RBI, CERT-In, SEBI) remain trademarks or official identifiers of their respective owners and authorities. See [NOTICE](NOTICE).
