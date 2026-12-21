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
| Contingency planning (CP) | Backup and recovery utilities, operator guidance and an experimental Patroni failover profile | Single-host is the supported baseline. The experimental profile has one local leader-kill test, no measured RTO/RPO or cross-host proof; define and rehearse deployment-specific recovery objectives. |
| Identification and authentication (IA) | API keys and optional OIDC/SAML browser sessions | IshAstra does not implement MFA. Configure and verify identity-provider policy separately. |
| Risk assessment and system integrity (RA/SI) | Assessment findings, dependency and container checks in CI | Scanner output is bounded by enabled adapters and is not an independent security assessment. |
| System and communications protection (SC) | Scope Gate, pinned destinations, Compose network segmentation | The Compose stack blocks direct API egress and PostgreSQL workers issue job-bound gateway tokens. Per-assessment containers and HA require additional verified topology controls. |

## Evidence workflow

For assessment evidence, use the supported frameworks and formats exposed by
the CLI:

```bash
ishastra evidence --help
```

The command currently supports NRB, NTA, and NCSP evidence-pack labels. Those
mappings are internal labels and are not verified against primary NRB/NTA/NCSP
texts. The command does not produce a NIST SP 800-53 control assessment.
Consult the [compliance overview](./nist.md) and
[production deployment limitations](../quickstart/production.md).
