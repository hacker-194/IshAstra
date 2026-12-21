# Recovery drill guidance

This project does not ship a chaos-testing environment or validated failure
thresholds. Do not apply generic cluster, database, or network failure
commands to production. In particular, do not infer failover behavior from
Helm/Kubernetes examples or queue implementations.

## Safe rehearsal

Rehearse only in an isolated, disposable environment running the exact release
and configuration you intend to operate:

1. Define the test owner, scope, rollback plan, and permitted failure
   injection. Use synthetic data and targets you control.
2. Take a backup using the [backup runbook](backup.md), transfer it to the
   recovery environment, and verify the transferred copy.
3. Perform the documented [restore](restore.md) procedure without connecting
   the environment to production traffic.
4. Verify readiness, audit-chain integrity, and an authorized smoke
   assessment.
5. Record elapsed time, data loss, manual actions, errors, and gaps. These
   results apply only to the tested environment and release.

## Do not assume

- The PostgreSQL Compose deployment has automatic failover or multi-host HA.
- The SQLite standby helper can promote PostgreSQL or fence a separate host.
- CI tests establish production RTO/RPO or recovery from a regional outage.
- A recovery objective is met until the exact restore path has been rehearsed.

Use the [disaster-recovery guidance](disaster-recovery.md) to define
organization-specific recovery procedures. IshAstra makes no availability,
RTO, or RPO commitment.
