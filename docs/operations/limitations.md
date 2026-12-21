# Known Limitations

This page summarizes documented boundaries in IshAstra `4.0.2`. Each item reflects the current architecture and deployment scope rather than an accidental omission.

## Scope & Execution Boundaries

- Assessments created through IshAstra are gated against the active scope document (`scope.example.json` or `ISHASTRA_SCOPE_FILE`) using hostname/wildcard include/exclude rules and `allowed_ports`.
- When external scanner binaries (`nmap`, `nuclei`, `nikto`, `sqlmap`) or isolated egress gateways are not deployed in the runtime container, IshAstra runs sandbox-safe baseline/config checks and transparently marks external binary adapters unavailable rather than claiming full network coverage.

## Persistence & Scaling

- **Single-writer topology**: PostgreSQL (`src/db/*`) hydrates an in-process workspace cache (`ensureDbHydrated()`) and writes changes through to Cloud SQL / PostgreSQL. Run a single authoritative server writer instance in front of PostgreSQL rather than load-balancing multiple stateful writers without an external cache/queue layer.
- **In-memory fallback**: When `SQL_HOST`, `SQL_DB_NAME`, `SQL_USER`, and `SQL_PASSWORD` are not configured, state stays in memory and resets on server restart.

## Compliance & Certifications

- IshAstra does **not** hold SOC 2 Type II, ISO/IEC 27001, or PCI DSS certification, and has not yet undergone an independent third-party penetration test.
- Regulatory frameworks (`NTA Byelaw 2077`, `NRB CRG 2023`, `NCSP 2023`, MAS, BNM, OJK, BSP, BOT, RBI/CERT-In/SEBI/DPDP, Vietnam Law 116/2025) are structured control mappings and evidence generators; statutory sign-off still requires qualified human auditors.

## Commercial & Billing

- Commercial tiers (NPR/USD), offline HMAC license keys (`lib/licensing.js`), and payment order tracking are implemented. Real payment settlement against eSewa, Khalti, ConnectIPS, or card processors requires operator-supplied merchant API credentials and reconciliation.
