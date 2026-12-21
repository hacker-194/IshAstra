> **Informational crosswalk only.** IshAstra has no PCI DSS assessment,
> attestation, or certification. This page is not a PCI DSS scope
> determination, SAQ, ROC, or QSA opinion.

# PCI DSS 4.0.1 crosswalk

PCI DSS applicability depends on the organization's payment environment,
cardholder-data flows, service-provider relationships, and assessed scope.
Consult a qualified assessor to determine whether IshAstra is in scope. Do not
rely on this project or its reports to establish PCI DSS compliance.

| Requirement area | Potentially relevant capability | Operator validation required |
|---|---|---|
| Network security | Scope checks and Compose network segmentation | Compose restricts API egress to the gateway and PostgreSQL workers issue job-bound capability tokens. Per-assessment containers and HA require additional verified controls. |
| Secure configuration | Container and CI configuration | Apply and verify your own system-hardening baseline; repository examples are not a compliant production configuration. |
| Protect stored account data | No claim that IshAstra is suitable for storing cardholder data | Determine data flows and prevent sensitive authentication data from entering targets, findings, logs, or evidence. |
| Protect transmitted data | TLS can be provided by an operator-managed reverse proxy | Configure, monitor, and verify transport security for every relevant connection. |
| Access control and authentication | API keys; optional OIDC/SAML browser sessions | IshAstra does not implement MFA. Configure identity-provider and privileged-access controls separately. |
| Logging and testing | Application audit chain and automated tests | These do not replace required log management, retention, vulnerability scans, penetration testing, or independent assessment. |
| Incident response and governance | Security policy and operational documentation | Organization-specific roles, incident procedures, vendor oversight, and evidence are required. |

The documented production baseline is single-host PostgreSQL. An experimental
Patroni profile passed one local Docker failover test but is not a certified or
cross-host HA deployment. Assessment tools are not isolated in per-assessment
containers. These boundaries must be considered in any system-scope or risk
analysis.

See the [compliance overview](./nist.md),
[security policy](https://github.com/hacker-194/IshAstra/blob/main/SECURITY.md),
and [production deployment guide](../quickstart/production.md).
