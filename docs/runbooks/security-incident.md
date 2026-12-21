# Security Incident Runbook

Immediate triage and containment procedures for suspected credential compromise, audit tampering, or unauthorized target activity on **IshAstra (Node.js 22 / PostgreSQL)**.

## 1. Contain Immediately

- **Stop writers** if tampering or active compromise is suspected (`docker compose down` or stop the Node.js service).
- **Preserve PostgreSQL forensics**:
  ```bash
  pg_dump -h "$SQL_HOST" -U "$SQL_ADMIN_USER" -d "$SQL_DB_NAME" -Fc -f "forensic-$(date +%Y%m%d_%H%M%S).dump"
  ```
- **Revoke Safe-Harbor Permits**:
  ```bash
  curl -fsS -X POST "http://127.0.0.1:3000/api/permits/$PERMIT_ID/revoke" \
    -H "Authorization: Bearer $ISHASTRA_API_KEY"
  ```
- **Rotate compromised API keys & signing secrets** (`ISHASTRA_API_KEY`, `ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_BUNDLE_SECRET`, `ISHASTRA_LICENSE_SECRET`, `ISHASTRA_PASSPORT_SECRET`).

## 2. Verify Audit Integrity & Export SIEM Timeline

```bash
curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  http://127.0.0.1:3000/api/audit/verify

curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  "http://127.0.0.1:3000/api/audit/export?format=ndjson&limit=1000" > audit-timeline.ndjson
```

Inspect `scope_gate_denied`, `assessment_completed`, `permit_revoked`, and `api_key_*` entries chronologically, keeping sanitized request IDs (`X-Request-ID`) for proxy correlation.

## 3. Recover Clean State

Restore the verified PostgreSQL snapshot with `pg_restore`, confirm `GET /api/ready` (`"audit_chain": true`), and follow [SECURITY.md](../../SECURITY.md) disclosure steps if platform software defects are found.