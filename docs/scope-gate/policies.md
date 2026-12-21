# Scope policies

IshAstra evaluates every target against one signed scope document. Unknown
fields are rejected. This page describes the fields currently enforced by
`src/ishastra/security/authorization/scope.py`.

## Scope fields

| Field | Type | Effect |
| --- | --- | --- |
| `include` | non-empty list of host patterns | Hosts that may be assessed. Exact names or `*.example.com` wildcards (subdomains only) |
| `exclude` | list of host patterns | Takes precedence over `include` |
| `authorized_networks` | list of CIDR strings | When non-empty, every resolved address must be inside one of these networks |
| `allowed_ports` | list of ports from 1 to 65535 | When non-empty, only these ports may be contacted; empty means any port |
| `allowed_asns` | list of positive integers | When non-empty, every resolved address must map to one of these ASNs through a configured lookup |
| `allowed_countries` | list of ISO 3166-1 alpha-2 codes | When non-empty, every resolved address must map to one of these countries through a configured lookup |
| `allow_broad_networks` | boolean, default `false` | Required to authorize networks broader than `/8` |
| `rules_of_engagement` | object | Testing hours, rate limits, prohibited techniques |
| `auth` / `collab` | object | Optional authenticated-scan principals or canary listener |
| `expires_at` | ISO 8601 timestamp | Expired scopes are refused |
| `revoked` | boolean | Revoked scopes are refused |

## Evaluation order

1. Parse the URL and reject ambiguous targets: whitespace, control characters,
   backslashes, credentials, percent-encoded hosts, and invalid DNS names.
2. Check the host against `exclude`, then `include`.
3. Enforce `allowed_ports`, expiry, revocation, and rules of engagement.
4. Resolve the hostname and validate every returned address:
   - With `authorized_networks` set, an address outside those networks is
     denied. Special-use addresses are allowed only when their network is
     explicitly authorized.
   - With `authorized_networks` empty, special-use addresses are denied.
   - With `allowed_asns` or `allowed_countries` set, the matching lookup must
     answer for the address and the answer must be allowed. A missing lookup or
     missing data denies the target.
5. Return one pinned destination (`scheme`, `host`, `port`, `ip`) for the
   connection. Adapters connect to that IP and do not resolve again.

CIDR, ASN, and country checks are additional constraints. Configured ASN and
country rules do not widen an `authorized_networks` allowlist.

## CIDR example

```json
{
  "program": "Internal pilot",
  "authorized_by": "Security lead",
  "authorization_ref": "CHG-1234",
  "include": ["app.internal.example"],
  "authorized_networks": ["10.20.0.0/16"],
  "allowed_ports": [443],
  "allow_broad_networks": false
}
```

## ASN and country example

```json
{
  "program": "Cloud estate",
  "authorized_by": "Security lead",
  "authorization_ref": "CHG-1234",
  "include": ["api.example.com"],
  "authorized_networks": ["203.0.113.0/24"],
  "allowed_asns": [64500],
  "allowed_countries": ["US"]
}
```

ASN and country lookups are not built in. Provide them with
`scope.register_intel(asn=..., country=...)`, or point
`ISHASTRA_SCOPE_INTEL_FILE` at a JSON file that maps CIDR prefixes to values:

```json
{
  "asn": {"203.0.113.0/24": 64500},
  "country": {"203.0.113.0/24": "US"}
}
```

Longest prefix wins. If a scope sets `allowed_asns` or `allowed_countries` but
no lookup is configured, every target fails closed with
`policy_unavailable`.

## Host patterns

- `example.com` matches only that exact host.
- `*.example.com` matches subdomains such as `api.example.com`, not
  `example.com` itself.
- `exclude` wins over `include`.
- IDNs must be supplied as punycode.

## Special-use addresses

Loopback, private, link-local, multicast, unspecified, reserved, and IPv6
transition addresses that embed a special-use IPv4 address are denied unless an
explicit `authorized_networks` entry covers them. See
[Concepts](concepts.md) and [Configuration](configuration.md) for the full gate
behavior.
