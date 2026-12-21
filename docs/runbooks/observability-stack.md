# Observability & SIEM Integration Runbook

Procedures for validating IshAstra runtime health, request correlation, and SIEM audit log ingestion.

## 1. Runtime Probes

```bash
curl -fsS http://127.0.0.1:3000/api/health
curl -fsS http://127.0.0.1:3000/api/ready
```

Check response headers for `X-Request-ID` (sanitized UUID emitted on every request) and confirm `storage` (`"postgresql"` or `"memory"`) and `audit_chain: true`.

## 2. SIEM Log Stream Health

Confirm Splunk, Elastic, QRadar, or Wazuh ingestion via `GET /api/audit/export`:

```bash
# NDJSON feed
curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  "http://127.0.0.1:3000/api/audit/export?format=ndjson&limit=25"

# ArcSight CEF feed
curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  "http://127.0.0.1:3000/api/audit/export?format=cef&limit=25"
```

Verify chain integrity with `GET /api/audit/verify`.