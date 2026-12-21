# External Scanner Policy & Binary Availability

IshAstra integrates baseline in-process checks directly in Node.js (`lib/adapters.js`) and tracks optional external scanner binaries (`nmap`, `nuclei`, `nikto`, `sqlmap`) transparently.

## Bounded Coverage Policy

- In-process adapters (`ishastra-http`, `ishastra-git-exposure`, `ishastra-openapi`, `ishastra-crawl`, `ishastra-authz`, `ishastra-ssrf-oob`, `ishastra-dynamic-validation`, `ishastra-tcp`) perform deterministic, non-destructive baseline checks gated by `checkScopeGate()`.
- External binaries (`nmap`, `nuclei`, `nikto`, `sqlmap`) are optional and are **not** bundled inside the default `node:22-alpine` image.
- `evaluateAdapterRuns()` inspects binary availability before assessment execution and records absent binaries as `status: 'unavailable'` with `partial: true`.

## Compliance Notes

- **NTA Cyber Security Byelaw 2077**: Clauses 53–55 (bi-annual audit reporting, quarterly PT/VA, annual IS audit).
- **NRB Cyber Resilience Guidelines 2023**: §§145–147 and 156 (regular vulnerability scanning and penetration testing).
- Automated checks verify citation accuracy (`20/20`), while statutory sign-off still requires qualified human auditors ([CLAIMS.md](../../CLAIMS.md)).

See [Built-in Adapters](built-in.md) and `tests/adapters.test.js`.
