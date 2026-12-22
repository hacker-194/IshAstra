> **Informational crosswalk only.** This is not a NIST assessment, control
> implementation statement, authorization to operate, or certification. Control
> applicability and evidence must be assessed for each system boundary.

# NIST SP 800-53 Rev. 5 crosswalk

The examples below identify areas where IshAstra capabilities may contribute
evidence. They do not establish that a control is satisfied. In particular,
the deployment's identity provider, host/network controls, monitoring,
retention, incident response, and recovery procedures remain operator-owned.

| Control area | Potentially relevant IshAstra capability | Evidence and limits to validate |
|---|---|---|
| Access control and information flow (AC) | API-key authorization, tenant filters, scope checks | Review key lifecycle, role configuration, target authorization, and tenant boundaries in the deployed configuration. |
| Audit and accountability (AU) | Hash-chained application audit records and signed evidence bundles | Validate key custody, export, retention, access restrictions, monitoring, and restore procedures independently. |
| Configuration management (CM) | Versioned source, CI checks, deployment examples | Customer change approval, production configuration baselines, drift detection, and approvals are not supplied by the code alone. |
| Contingency planning (CP) | `pg_dump` / `pg_restore` operator guidance and backup runbooks | Single-host is the supported baseline. There is no multi-host failover or measured RTO/RPO; define and rehearse deployment-specific recovery objectives. |
| Identification and authentication (IA) | Bearer API keys, Firebase Google Sign-In, RFC 6238 TOTP MFA | Configure and verify identity-provider policy and privileged-access controls separately. |
| Risk assessment and system integrity (RA/SI) | Assessment findings, dependency and container checks in CI | Scanner output is bounded by enabled adapters and is not an independent security assessment. |
| System and communications protection (SC) | Scope Gate, SSRF destination guard, HTTPS reverse proxy, Compose separation | Per-assessment containers, network egress controls, and HA require additional operator-verified topology controls. |

## Evidence workflow

For assessment evidence, use the compliance API (`GET /api/compliance/verify`,
`GET /api/compliance/frameworks`, `GET /api/compliance/evidence-pack/{id}`).
The bundled mappings cover Nepal (NTA Byelaw 2077, NRB CRG 2023, NCSP 2023)
and regional Asian frameworks; they do not produce a NIST SP 800-53 control
assessment. Consult the [compliance overview](./nist.md) and
[production deployment limitations](../quickstart/production.md).
