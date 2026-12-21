# Scope Gate configuration

The schema is `src/ishastra/security/authorization/scope_schema.json`.
Validation is strict: unknown fields raise `ValueError`.

## Minimal scope document

```json
{
  "version": 2,
  "program": "Example assessment",
  "authorized_by": "Security Team",
  "authorization_ref": "ENG-2026-001",
  "include": ["app.example.com"],
  "exclude": ["admin.example.com"],
  "authorized_networks": ["203.0.113.0/24"],
  "allowed_ports": [443],
  "allow_broad_networks": false,
  "expires_at": "2026-12-31T23:59:59Z"
}
```

## Fields

| Field | Required | Type | Notes |
| --- | --- | --- | --- |
| `version` | Yes | integer | `2` is current. `1` is accepted for legacy documents. |
| `program` | Yes | string | Non-empty engagement name. |
| `authorized_by` | Yes | string | Name or role of the authorizing person. |
| `authorization_ref` | Yes | string | Contract, ticket, or legal reference. |
| `include` | Yes | string array | Non-empty. Hostnames, `*.domain` wildcards, IP literals, or CIDRs. |
| `exclude` | No | string array | Takes precedence over `include`. |
| `authorized_networks` | No | string array | CIDRs that resolved IPs must fall inside. Empty means public addresses only. |
| `allowed_ports` | No | integer array | Ports from 1 to 65535. Empty means any port on an allowed host. |
| `allow_broad_networks` | No | boolean | Default `false`. Required for networks broader than `/8`. |
| `allowed_asns` | No | integer array | Positive AS numbers. Needs an ASN lookup. |
| `allowed_countries` | No | string array | ISO 3166-1 alpha-2 codes. Needs a country lookup. |
| `auth` | No | object | Test principals: `users` with `id`, optional `bearer`, `cookies`, `headers`. |
| `collab` | No | object | Optional canary listener with `host` and `port`. |
| `rules_of_engagement` | No | object | `testing_hours`, `rate_limit_rps`, `max_requests`, `target_rate_limit_rps`, `max_requests_per_target`, `prohibited_techniques`, `required_notifications`, `high_risk_allowed`, `data_handling`. |
| `expires_at` | No | ISO 8601 string | Expired scopes are refused. |
| `revoked` | No | boolean | Revoked scopes are refused. |
| `revoked_at` | No | ISO 8601 string | Required when `revoked` is true. |
| `revoked_by` | No | string | Required when `revoked` is true. |
| `revocation_reason` | No | string | Required when `revoked` is true. |
| `metadata` | No | object | String key-value pairs for audit and tooling. |
| `issued_at` | No | ISO 8601 string | Set by `ishastra scope-sign`. |
| `signature` | No | object | Ed25519 signature written by `ishastra scope-sign`. |

`testing_hours` accepts `HH:MM-HH:MM [UTC], Day-Day`, for example
`09:00-18:00 UTC, Mon-Fri`. Only UTC is accepted. Other time zones are refused
so the gate cannot enforce the wrong window.

`rate_limit_rps` paces each job's adapters, and `max_requests` is a hard
per-job request cap (1 to 1,000,000; default 10,000 when omitted).
`target_rate_limit_rps` and `max_requests_per_target` add optional per-target
limits (rate 1 to 1,000 per second; cap 1 to 1,000,000 per target host).
Built-in HTTP probes (including crawler and Git-exposure requests) charge and
pace against these limits. When a limit is hit, the job fails closed and
records a `limit_events` entry (`request_cap` or `target_request_cap`) in job
evidence and the audit chain. `testing_hours`, `prohibited_techniques` and
`required_notifications` are validated and stored in the scope and enforced on
the request path. Only signed `rules_of_engagement.high_risk_allowed` permits
destructive actions such as SQLMap; a per-job `high_risk` flag does not.

## Environment variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `ISHASTRA_SCOPE_FILE` | `scope.json` | Scope document path in global mode. |
| `ISHASTRA_SCOPE_MODE` | `auto` | `auto`, `global`, or `managed`. |
| `ISHASTRA_REQUIRE_TARGET_OWNERSHIP` | `managed` | When non-local API targets need a verified ownership challenge: `managed`, `all`, or `off`. See [Target Ownership API](../api/ownership.md). |
| `ISHASTRA_SCOPE_JWKS` | empty | Public JWKS file for signed scope verification. When set, unsigned scopes are refused. |
| `ISHASTRA_SCOPE_MAX_AGE_SECONDS` | `86400` | Maximum age of a signed document. |
| `ISHASTRA_SCOPE_RESOLVE_CACHE_TTL_SECONDS` | `5` | DNS resolution cache TTL. |
| `ISHASTRA_SCOPE_INTEL_FILE` | empty | JSON file with CIDR-to-ASN and CIDR-to-country maps. |
| `ISHASTRA_SCOPE_JIT_URL` | empty | Optional just-in-time authorization URL. Failure denies. |


## Signing

```bash
# Create a scope interactively
ishastra scope-wizard --output scope.json --sign

# Or sign an existing document
ishastra scope-keygen --kid 2026-12 --key scope-signing-key.pem --jwks scope-jwks.json
ishastra scope-sign --scope scope.json --key scope-signing-key.pem --kid 2026-12
```

The private key stays off the server. Publish only `scope-jwks.json`. The
signature covers every field except `signature`. Changing any field breaks
verification.

## Validate a document

```bash
python - <<'PY'
from ishastra.security.authorization.scope import validate_scope_file
ok, error = validate_scope_file("scope.json")
print("valid" if ok else error)
raise SystemExit(0 if ok else 1)
PY
```

`load()` is atomic: an invalid file raises and leaves the previous valid policy
in place. Startup refuses a scope that needs ASN or country data with no lookup
installed.

## Programmatic use

```python
from ishastra.security.authorization.scope import (
    Scope,
    ScopeGate,
    bound,
    configure_signing,
)

scope = Scope(
    program="Example",
    authorized_by="Security Team",
    authorization_ref="ENG-2026-001",
    include=("app.example.com",),
    authorized_networks=("203.0.113.0/24",),
    allowed_ports=(443,),
)

with bound(scope):
    result = ScopeGate.validate_outbound("https://app.example.com/", scope)
    print(result.allowed, result.denial_code)
```

Use `config/scope-jwks.json` and `configure_signing(jwks=...)` or
`ISHASTRA_SCOPE_JWKS` to enforce signatures.

## Related

- [Concepts](concepts.md)
- [Policies](policies.md)
- [Break Glass](break-glass.md)
- [API: Scope Management](../api/scope-management.md)
