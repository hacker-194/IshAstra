# Failover & PostgreSQL Resilience

IshAstra `4.0.2` runs as a **single authoritative Node.js 22 writer** connected to PostgreSQL / Cloud SQL (`pg.Pool`, `SQL_POOL_MAX` default 20).

## Recovery & Resilience Model

- **Application layer**: Single-writer process behind a TLS reverse proxy (`GET /api/health` and `GET /api/ready`).
- **Database failover**: Handled by your managed PostgreSQL / Cloud SQL provider's synchronous standby promotion, or by restoring a custom-format backup (`pg_restore`) onto a replacement host.
- **Post-failover verification**: After database promotion or restore, restart the Node.js process (or verify `ensureDbHydrated()` reconnects cleanly) and confirm:
  ```bash
  curl -fsS http://127.0.0.1:3000/api/ready
  curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" http://127.0.0.1:3000/api/audit/verify
  ```

Multi-writer active/active application scaling is tracked on [ROADMAP.md](../../ROADMAP.md). See [Production Deployment](../quickstart/production.md).
