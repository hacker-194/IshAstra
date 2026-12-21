# Acceptable Use

IshAstra is a security assessment and audit-evidence platform built exclusively for **authorized testing and compliance readiness**.

## Authorization Is Yours to Obtain

- You must hold explicit, documented written permission from the owner of every domain, IP address, or application before running an assessment or configuring it in `scope.example.json` (`ISHASTRA_SCOPE_FILE`).
- A scope document or Safe-Harbor Digital Testing Permit (`PERMIT.*`) is a **technical and operational control**, not independent legal authority if issued without the asset owner's consent.
- If authorization is ambiguous or expired, stop immediately.

## Prohibited Activities

- Assessing, probing, or enumerating systems without explicit owner authorization.
- Modifying code or configuration to disable or bypass `checkScopeGate()`, `validateExternalUrl()`, SSRF blocks, authentication checks, or the tamper-evident audit chain.
- Exploiting vulnerabilities or exfiltrating sensitive personal, financial, or customer data beyond minimal non-destructive proof-of-concept evidence permitted by your engagement rules.
- Any use violating applicable cybercrime, data-protection, export-control, or regulatory laws.
- Misrepresenting IshAstra control crosswalks or `20/20` compliance verifier results as a statutory regulator certification, SOC 2 Type II report, or ISO/IEC 27001 certificate.

## Operator Responsibilities

- Safeguard `ISHASTRA_API_KEY`, `ISHASTRA_AUDIT_HMAC_KEY`, `ISHASTRA_BUNDLE_SECRET`, `ISHASTRA_LICENSE_SECRET`, `ISHASTRA_PASSPORT_SECRET`, PostgreSQL credentials, and collected evidence packs.
- Review and redact sensitive evidence before sharing compliance dossiers or Trust Passports externally.
- Keep dependencies and container images patched; report vulnerabilities privately per [SECURITY.md](SECURITY.md).

## No Warranty

The software is provided under the [Apache License 2.0](LICENSE) without warranty. Maintainers and contributors assume no liability for unauthorized testing or damages caused by operator misuse.
