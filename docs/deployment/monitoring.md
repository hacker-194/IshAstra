# Monitoring, Health & SIEM Telemetry

IshAstra provides liveness/readiness probes, tamper verification endpoints, sanitized request tracing, and SIEM-ready audit log exports.

## Health & Integrity Endpoints

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /api/health` | Public | Liveness probe returning service version and uptime (`200 OK`) |
| `GET /api/ready` | Public | Readiness check verifying PostgreSQL hydration (`storage: "postgresql"` or `"memory"`) and audit chain integrity |
| `GET /api/audit/verify` | Auth | Walks every row in `audit_entries` and verifies `prev_hash` → `chain_hash` continuity |
| `GET /api/audit/export` | Auth | Streams audit entries in `format=ndjson` (default) or `format=cef` for SIEM ingestion |
| `GET /api/compliance/verify` | Auth | Executes the automated `20/20` compliance citation and brand hygiene self-test |

## SIEM Export (`NDJSON` & `CEF`)

Ingest hash-chained audit logs into Splunk, Elastic, QRadar, or Wazuh using cron, Fluent Bit, or Logstash HTTP polling:

```bash
curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  "http://127.0.0.1:3000/api/audit/export?format=ndjson&limit=500"
```

Operators can also download NDJSON directly via **Export SIEM (NDJSON)** inside the **Audit Log** tab of the web console.

## Request Correlation & Security Headers

Every HTTP response emits a sanitized UUID `X-Request-ID`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, and `Cache-Control: no-store` on `/api/*` routes.

## Operator Monitoring

Deploy your own host, container, and PostgreSQL monitoring. Useful signals are
`/api/health` and `/api/ready` availability, process memory and CPU, disk space,
and PostgreSQL connection count. The repository does not ship Prometheus or
Grafana dashboards.
