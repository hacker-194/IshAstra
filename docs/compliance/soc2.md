> **Informational crosswalk only.** IshAstra has no SOC 2 report or
> attestation. This page is not a readiness assessment and does not claim that
> any Trust Services Criterion is satisfied.

# SOC 2 Trust Services Criteria crosswalk

SOC 2 reports assess an organization's controls over a defined system and
period. A software feature, repository test, or assessment report cannot
substitute for the independent examination or evidence of operating
effectiveness.

| Criteria area | Potentially relevant capability | Evidence and limits to validate |
|---|---|---|
| Security (CC) | API authentication, scope authorization, audit records, CI checks | Validate the deployed identity policy, change approvals, monitoring, incident response, and control operation over the review period. |
| Availability (A) | Health/readiness endpoints and database backup tools | The supported production baseline is single-host. There is no supported HA topology or availability commitment; operators must define and test recovery objectives. |
| Confidentiality (C) | Tenant-aware application access, redaction, encryption options | Validate the actual data classification, key management, tenant boundary, retention, and access controls. |
| Processing Integrity (PI) | Scope validation, job state, findings, and signed evidence artifacts | Validate coverage, error handling, monitoring, and evidence integrity for the actual workload. |
| Privacy (P) | Data minimization and redaction features | Privacy notice, lawful basis, subject requests, retention, and regulatory obligations are organization-owned. |

IshAstra does not implement MFA. PostgreSQL workers issue job-bound gateway
capability tokens, but assessment tools are not isolated in per-assessment
containers in the Compose baseline. Other topologies need independently
verified egress controls. Do not treat organization workspaces as an
untrusted-customer SaaS isolation boundary.

For product limitations and evidence generation, see the
[compliance overview](overview.md),
[CLAIMS.md](https://github.com/hacker-194/IshAstra/blob/main/CLAIMS.md), and
[production deployment guide](../quickstart/production.md).
