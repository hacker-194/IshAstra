# Incident Response Runbook

Quick-reference recovery actions for operational incidents in **IshAstra (Node.js 22 / Express 5 / PostgreSQL)**.

## 1. Audit Chain Verification Failure (SEV-1)

- Check `GET /api/audit/verify` and `GET /api/ready`.
- Verify whether `ISHASTRA_AUDIT_HMAC_KEY` changed unintentionally across restarts.
- Preserve a `pg_dump` forensic copy, inspect recent entries via `GET /api/audit/export?format=ndjson`, and restore from the last verified PostgreSQL backup if direct database tampering occurred.

## 2. Repeated Scope Gate Denials (SEV-2)

- Inspect denied targets and actors via `GET /api/audit/export?format=ndjson`.
- Validate intended behavior against `POST /api/scope/check`.
- Revoke any leaked API keys immediately and re-verify `GET /api/scope`.

## 3. Webhook Delivery Verification (SEV-3)

Test HMAC-SHA256 webhook signature delivery with Node.js:

```bash
PAYLOAD='{"event":"test"}'
SIG=$(node -e "const c=require('node:crypto'); console.log(c.createHmac('sha256', process.env.ISHASTRA_WEBHOOK_SECRET).update(process.argv[1]).digest('hex'))" "$PAYLOAD")
curl -fsS -X POST https://receiver.example.com/ishastra-webhook \
  -H "Content-Type: application/json" \
  -H "X-Ishastra-Signature: sha256=$SIG" \
  -d "$PAYLOAD"
```

## 4. Database Connectivity / TLS Expiry

- Confirm PostgreSQL reachability (`SQL_HOST`, `SQL_DB_NAME`, `SQL_USER`), inspect `/api/ready`, and renew reverse-proxy TLS certificates before expiration.