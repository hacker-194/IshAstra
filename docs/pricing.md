# Licensing & Commercial Tiers

IshAstra's core platform source code in this repository is licensed under the **Apache License 2.0** ([LICENSE](../../LICENSE)). For real-world enterprise, BFSI, telecom, and partner deployments, IshAstra also includes commercial tier definitions, offline license signing, and white-label partner portal APIs (`lib/licensing.js`).

## What Is Included in Open Source (Apache-2.0)

- Default-deny Scope Gate, SSRF protections, and hash-chained audit logs
- PostgreSQL / Cloud SQL Drizzle ORM persistence (`src/db/*`)
- Firebase Google Sign-In + Bearer API keys + RFC 6238 TOTP MFA
- Nepal & Asia regulatory compliance crosswalks + `20/20` self-verifier
- Trust Passports (`PASSPORT.*`), 6-Hour Emergency Roll-Call (`ATTEST.*`), and Safe-Harbor Permits (`PERMIT.*`)

## Commercial Tiers & Partner Workflow (`lib/licensing.js`)

`GET /api/pricing` and the **Partners & Plans** SPA view expose:
- **Commercial Plans (NPR / USD)** tailored for organizations, regulated financial institutions, and partner MSPs
- **Offline Signed License Keys** (`ISHASTRA_LICENSE_SECRET`) verifiable air-gapped
- **Payment Order Recording** supporting Nepal & global methods (eSewa, Khalti, Bank Transfer, Card) and partner sub-tenant portals

> **Honest Settlement Boundary**: Automated real-money payment settlement webhooks are not connected out of the box; operators connect their own merchant API credentials or settle invoices via offline bank/manual verification before issuing signed license keys.

Support policy: [SUPPORT.md](../../SUPPORT.md).
