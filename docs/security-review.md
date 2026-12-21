# Security Review Process

IshAstra is a community project. This page describes the reviews that actually
happen in the repository; it is not a claim of a staffed security team, a paid
bug bounty, or an independent audit.

## Outbound connection audit (2026-12-20)

Every place the code can open an outbound connection, and whether it is routed
through the Scope Gate:

| Path | Where | Gate enforced? | Current control / limitation |
| --- | --- | --- | --- |
| Built-in HTTP adapters (HTTP, crawler, dynamic validation, OpenAPI, authz diff, SSRF OOB, Git exposure) | `core/adapters.py`, `core/probe.py`, `core/crawler.py`, `core/exposure.py` | Yes | Each request calls `scope_destination()` and connects only to the pinned IP; redirects are not followed for assessment requests; out-of-scope candidates are refused. |
| Built-in TCP adapters | `core/ports.py`, `core/adapters.py` | Yes | Uses `checked_destination()` and connects to the pinned IP/port only. |
| Authenticated-scan login helper | `core/auth.py` | Yes | Uses `scope_destination()`/pinned `EndpointProbe` for target login requests. |
| External tools (`nmap`, `nuclei`, `nikto`, `sqlmap`) | `core/adapters.py`, `security/egress_gateway.py` | Yes, through the gateway | Fail closed without `ISHASTRA_GATEWAY_URL`; tools use the CONNECT gateway and job-bound capability tokens. The tool process itself is not sandboxed, so a hostile tool binary or broken proxy configuration remains outside the gate's boundary. |
| Entry-point and out-of-process plugins | `core/adapters.py`, `core/plugin_runner.py` | **No** | Disabled by default; both loaders require `ISHASTRA_ALLOW_PLUGINS=1`. When enabled they run with worker privileges and can open their own sockets. |
| Target ownership HTTP challenge | `core/ownership.py` | No (control-plane check, not an assessment) | Resolves the host, rejects any special-use/private address, connects to the pinned public IP with the original `Host` and SNI, and does not follow redirects. This was a direct, unpinned request before 2026-12-20. |
| Target ownership DNS TXT challenge | `core/ownership.py` | No (control-plane check) | Queries the fixed Cloudflare DoH endpoint (`cloudflare-dns.com`) with the challenged hostname; it does not connect to the target. |
| Alert and job webhooks | `monitor.py` | **No** | Restricted to public HTTPS URLs, resolves and rejects special-use addresses, then posts to the pinned IP with the original `Host` header. Not constrained by engagement scope; webhook destinations are platform configuration. |
| OIDC/SAML login flows | `core/auth.py`, `api/routers/auth.py` | **No** | Calls the configured identity-provider issuer, token, JWKS and userinfo endpoints. Admin-configured platform path, not an assessment target; it has no Scope Gate check. |
| Scope JIT authorization service | `security/authorization/scope.py` (`ISHASTRA_SCOPE_JIT_URL`) | No (policy service) | Calls the configured operator URL; an error or denial fails closed. It is not an assessment target. |
| Collaboration listener client | `core/collab.py` | No (listener poll) | Polls the configured listener URL over HTTP(S); the SSRF OOB adapter's target requests still go through the gate, and out-of-band target callbacks must traverse the configured listener/gateway path. |
| Value providers (Vault, object storage, database, Redis) | deployment configuration | No | Infrastructure dependencies configured by the operator, outside the assessment scope model. |

### Findings and limits

- No built-in assessment target HTTP or TCP path was found that bypasses the
  Scope Gate after the ownership HTTP hardening.
- The crawler and Git-exposure adapter previously created probes without the
  job rate limiter/request cap; this is fixed in Phase 2 so their probe
  requests are counted and paced alongside the other built-in probe adapters.
- External scanners and enabled plugins are not OS-sandboxed. For a hard network
  boundary, use the gateway plus host firewall/NetworkPolicy or Kubernetes Jobs
  with a verified policy; the gateway is only as strong as the tool using it
  and the operator's network configuration.
- OIDC/SAML and webhook endpoints are intentionally outside the engagement
  Scope Gate and should be restricted by deployment egress policy if the host
  is shared with untrusted users.

## Review types

### Every pull request

- Authentication and authorization changes require a second reviewer.
- Scope Gate changes require a second reviewer and must keep the adversarial,
  property, and TLA+ checks green.
- New adapters must call `checked_destination()` before any network operation
  and must not resolve a target independently of the gate.
- Crypto, secret handling, and redaction changes require a reviewer familiar
  with those modules.

### Before a release

CI is the evidence, not a separate attestation:

- `ruff`, `mypy`, and the SQLite/PostgreSQL test suites
- Scope Gate unit, adversarial, property, DNS-variation, and mutation tests
- TLA+ model checking (bounded state exploration, not a proof)
- Bandit and Semgrep SAST, CodeQL analysis, and TruffleHog secret scanning
- Dependency Review on pull requests (`fail-on-severity: high`) and the
  `pip-audit` report generated in CI
- container image and configuration scans with Trivy
- Helm lint and kubeconform validation

The exact commands and thresholds are in `.github/workflows/ci.yml` and
`.github/workflows/security-scan.yml`.

## Review checklist

### Authentication and authorization

- [ ] Every non-public endpoint uses `require_auth` or `require_admin`.
- [ ] Write requests require a write-scoped key; read-only keys cannot mutate.
- [ ] Tenant identity comes from a validated API key, never a request header.
- [ ] Every outbound adapter path goes through `checked_destination()`.
- [ ] External scanners receive the pinned IP, not a hostname they can resolve
      independently; redirects are disabled or ignored.
- [ ] Background jobs re-check that the bound policy is still valid.

### Data protection

- [ ] Tenant predicates are present on every application query.
- [ ] PostgreSQL RLS is enabled only with a non-superuser application role; see
      `DEPLOYMENT.md`.
- [ ] Secrets and credentials never appear in logs, findings, or SARIF.
- [ ] Encryption keys and HMAC keys come from the environment/secret manager.
- [ ] Backups are verified and one restore is rehearsed.

### Input and execution

- [ ] API bodies are bounded by size and nesting depth.
- [ ] SQL is parameterized.
- [ ] External tools run with argument arrays, a minimal environment, a
      deadline, and process-group termination.
- [ ] Tool output is size-bounded and parsed defensively (for example,
      `defusedxml` for nmap XML).

## Vulnerability reporting

Use GitHub's private advisory flow described in [`SECURITY.md`](https://github.com/hacker-194/IshAstra/blob/main/SECURITY.md).
There is no paid bounty and no contractual response SLA. Do not send reports to
an address that is not listed there.

## Compliance pages

`docs/compliance/*` contains control mappings. It is **not** a certification,
attestation, or independent audit. MFA, TLS termination, and high availability
are deployment responsibilities, not features IshAstra implements itself.
