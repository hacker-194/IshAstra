> **Scope notice:** These pages are informational crosswalks, not an audit,
> attestation, legal opinion, or certification. IshAstra has no SOC 2, ISO 27001,
> or PCI DSS certification. Verify every control against the exact deployment
> and obtain qualified compliance advice before relying on it.

# Compliance and evidence

IshAstra provides authorization checks, assessment findings, audit records, and
signed evidence artifacts. Those product features do not make an operator's
environment compliant. The framework pages are starting points for mapping
features to control topics; they are not statements that a control is fully
implemented or effective in a customer's environment.

## What the product provides

- **Authorization:** scope documents can be signed and checked by the Scope
  Gate. PostgreSQL workers issue job-bound gateway capability tokens. Compose
  blocks direct target egress and shares the API process across jobs; other
  topologies need independently verified per-assessment controls.
- **Audit and evidence:** the application has a tamper-evident audit chain and
  signed evidence-bundle support. Operators remain responsible for key custody,
  independent log retention, and validating the evidence.
- **Identity:** API keys are supported; OIDC/SAML browser sessions are optional
  operator-configured integrations. IshAstra does not implement MFA.
- **Deployment:** the documented PostgreSQL production baseline is single-host.
  There is no supported multi-host HA or automatic failover topology.
- **Isolation:** assessments are not run in per-assessment containers. Do not
  treat an organization workspace as a hosted SaaS isolation boundary for
  untrusted customers.
- **Operations:** TLS termination, backup schedules, retention, alert routing,
  access reviews, and recovery objectives are deployment/operator choices; this
  repository does not provide contractual RTO/RPO guarantees.

## Evidence generation

The `ishastra evidence` command generates assessment-based evidence for NRB,
NTA, and NCSP. It does not generate an audit package or certification for SOC 2,
ISO 27001, PCI DSS, or NIST SP 800-53.

```bash
ishastra evidence \
  --target https://authorized.example.com \
  --scope scope.json \
  --framework nrb \
  --format json \
  --output evidence.json
```

Only assess targets for which you have explicit authorization. Review the
generated output and retain supporting records using your organization's
approved process. Evidence from a scanner is not, by itself, proof that an
organizational control is designed or operating effectively.

## Framework crosswalks

The linked pages identify control topics that may be relevant to IshAstra
deployments. They intentionally do not assign implementation percentages or
certification status:

- [NIST SP 800-53 Rev. 5](nist.md)
- [ISO/IEC 27001:2022](iso27001.md)
- [SOC 2 Trust Services Criteria](soc2.md)
- [PCI DSS 4.0.1](pci-dss.md)

For evidence and product-claim limits, see
[CLAIMS.md](https://github.com/hacker-194/IshAstra/blob/main/CLAIMS.md),
[production deployment](../quickstart/production.md), and
[known limitations](../operations/limitations.md).
