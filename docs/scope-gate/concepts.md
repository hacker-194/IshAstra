# Scope Gate Concepts

IshAstra enforces **default-deny authorization** (`lib/scope_gate.js`) before creating or running any assessment. If no valid scope is configured, or a target fails any rule, the request fails closed with HTTP `403` and logs a hash-chained `scope_gate_denied` entry.

## Evaluation Order (`checkScopeGate`)

1. **Scope Presence**: Confirms an authorized scope document is active (`activeScope` from `ISHASTRA_SCOPE_FILE` or updated via `POST /api/scope`). Missing scopes deny automatically.
2. **URL & Scheme Normalization**: Parses the target with `new URL(...)`, enforces `http:` or `https:`, normalizes hostname casing, strips trailing DNS dots, and unwraps IPv6 brackets (`[::1]` → `::1`).
3. **Port Validation**: Derives explicit or default scheme port (`80` / `443`) and rejects non-integer or out-of-range (`1..65535`) ports.
4. **Explicit Exclusion (`exclude` wins)**: Evaluates `exclude` patterns first using `hostMatchesPattern()`. Exclusions always override wildcard or exact `include` rules.
5. **Allowlist Matching (`include`)**: Checks exact hostnames or `*.domain.tld` wildcard subdomains (matching subdomains only, not the apex domain itself unless listed explicitly).
6. **Allowed Ports (`allowed_ports`)**: Restricts destinations to authorized TCP ports when `allowed_ports` is populated.

## Combined SSRF Protection (`lib/ssrf_guard.js`)

While `lib/scope_gate.js` governs authorized assessment targets, outbound platform operations (webhooks, integrations, and Trust Passport header probes) pass through `validateExternalUrl()` and `runSafeHeaderProbe()` in `lib/ssrf_guard.js`:

- Resolves DNS before issuing outbound HTTP fetches.
- Rejects loopback (`127.0.0.0/8`, `::1`), RFC 1918 private subnets, carrier-grade NAT (`100.64.0.0/10`), cloud metadata (`169.254.169.254`), and link-local / ULA IPv6 ranges.
- Disables HTTP redirects (`redirect: 'manual'`) so a `302` cannot pivot onto internal networks.

## Related

- [Scope Gate Configuration](configuration.md)
- [Scope Policies](policies.md)
- [Enforcement Matrix](enforcement-matrix.md)
- [Standalone Scope Gate](standalone.md)
