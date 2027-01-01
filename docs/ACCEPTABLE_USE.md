# Acceptable use

IshAstra runs security checks and keeps audit evidence. Use it only on systems that you have written permission to test. Testing others without it is a crime in most countries.

This page says how IshAstra is meant to be used. It adds no condition to the [license](../LICENSE).

## Get permission first

- You must hold explicit written permission from the owner of every domain, IP address, or application before running an assessment or configuring it in your scope file (`ISHASTRA_SCOPE_FILE`) or via `/api/scope`.
- A scope document or testing permit (`PERMIT.*`) is a technical control. It is not legal authority if the asset owner did not give consent.
- If authorization is ambiguous or expired, stop immediately.

## What is not allowed

- Assessing, probing, or enumerating systems without explicit owner authorization.
- Modifying code or configuration to disable or bypass `checkScopeGate()`, `validateExternalUrl()`, SSRF blocks, authentication checks, or the tamper-evident audit chain.
- Exploiting vulnerabilities or taking sensitive personal, financial, or customer data beyond the minimal non-destructive proof that your engagement rules permit.
- Any use that violates applicable cybercrime, data-protection, export-control, or regulatory laws.
- Presenting a control mapping, report, or Trust Passport as a certification by a regulator, a SOC 2 report, or an ISO/IEC 27001 certificate.

## What operators must do

- Protect `ISHASTRA_API_KEY`, `ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_BUNDLE_SECRET`, `ISHASTRA_PASSPORT_SECRET`, PostgreSQL credentials, and collected evidence.
- Review and redact sensitive evidence before sharing reports or Trust Passports.
- Keep dependencies and container images patched. Report vulnerabilities privately as described in [SECURITY.md](../SECURITY.md).

## No warranty

The software comes without warranty, see the [license](../LICENSE). Maintainers and contributors accept no liability for unauthorized testing or for damage caused by misuse.
