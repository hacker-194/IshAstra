# PostgreSQL HA Deployment with Patroni

This deployment provides **automatic failover** and **synchronous replication** for PostgreSQL, addressing the single-point-of-failure limitation of the single-host deployment.

## Architecture

```
etcd-1 ◄───► etcd-2 ◄───► etcd-3
    │
    ▼
patroni-1 ◄───► patroni-2 ◄───► patroni-3
   (LEADER)      (REPLICA)      (REPLICA)
       │
       ▼
    HAProxy (5432/5433)
       │
       ▼
  IshAstra API
```

## Quick Start

```bash
cd deploy/ha/postgres-patroni
cp .env.example .env
# Edit .env with secure passwords
docker compose up -d
```

## Connection Endpoints

| Endpoint | Port | Purpose |
|----------|------|---------|
| Write (Leader) | 5432 | All writes, transactions |
| Read (Any Replica) | 5433 | Read-only queries, reporting |
| Patroni REST API | 8008 | Health checks, cluster status |

## Failover Behavior

1. Leader fails → Patroni detects via etcd, promotes healthiest replica
2. Synchronous replication → Zero data loss
3. HAProxy → Routes writes to new leader automatically
4. Application → Must handle connection reset and reconnect

## Verification

```bash
# Check cluster status
curl http://localhost:8008/cluster

# Check leader
curl http://localhost:8008/leader

# Check replicas
curl http://localhost:8008/replica

# Test failover (kill leader)
docker compose kill patroni-1
# Verify new leader elected within 10-15 seconds
```

## Production Considerations

- Minimum 3 nodes for quorum (etcd + Patroni)
- Synchronous replication = zero data loss, higher latency
- Network: Low latency between nodes (<1ms ideal)
- Backups: Use pg_basebackup or WAL-G on replicas
- Monitoring: Patroni exposes metrics at /metrics (Prometheus)

## Limitations

- Does not provide multi-region HA
- Requires odd number of etcd nodes (3, 5, 7)
- Application must handle connection pooling with reconnect logic
- Not tested in CI — requires 6+ node test cluster