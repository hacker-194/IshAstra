# Privacy Policy

**Last updated:** 2026-12-23

This notice covers the open-source IshAstra platform codebase.

## No Maintainer Telemetry

IshAstra contains no hidden telemetry and does not phone home to maintainers. Outbound network calls occur only for operator-configured capabilities:
- **PostgreSQL / Cloud SQL** persistence when `SQL_*` environment variables are configured
- **Firebase Google Sign-In** ID-token verification when enabled via `firebase-applet-config.json`
- **Explicit operator actions** such as Safe Header Probes (`/api/passports/:id/probe`), authorized assessment targets, or optional external scanner binaries, protected by the Scope Gate, SSRF destination guard, scoped egress proxy, and runtime network policy hooks
- **Operator-configured error alerts** sent to the HTTPS endpoint in `ISHASTRA_ERROR_WEBHOOK_URL` when set (redacted error records only)

## Data You Process

Operators control their PostgreSQL database (`users`, `workspace_state`, `workspace_records`, `audit_entries`, `revoked_permit_ids`), assessment records, Trust Passports, permits, and backups. In browser sessions, authentication tokens are requested on demand in memory and never stored in `localStorage` or `sessionStorage`.

## Public Community Channels

Never paste secrets, API keys, private scope files, or confidential vulnerability data into public GitHub Issues or Discussions. Report security vulnerabilities privately per [SECURITY.md](../../SECURITY.md).

---

*Plain-language summary, not legal advice. Operators deploying commercial hosted instances must maintain their own privacy notices and DPAs.*
