# Target Ownership API

A signed scope proves what an operator declared. It does not prove that the
operator controls a public host. When ownership enforcement is active, IshAstra
refuses non-local targets on `POST /api/assess` and `POST /api/probe` until the
tenant proves control of the hostname.

## Enforcement modes

`ISHASTRA_REQUIRE_TARGET_OWNERSHIP` selects when the check runs:

| Value | Behavior |
|-------|----------|
| `managed` (default) | Enforce in managed/tenant authorization mode. Global-mode deployments keep using only the signed scope |
| `all` | Enforce in global and managed mode |
| `off` | Disable the ownership check |

Local targets (loopback, private or special-use IP addresses, `.local`,
`.internal`, and `.localhost`) never need a challenge. Public IP addresses
cannot publish a DNS or HTTPS challenge, so they are refused while enforcement
is active; submit a DNS hostname instead.

## Create a challenge

```http
POST /api/ownership/challenges
Authorization: Bearer $ISHASTRA_API_KEY
Content-Type: application/json

{"host": "app.example.com"}
```

Response:

```json
{
  "host": "app.example.com",
  "token": "random-token",
  "record_name": "_ishastra-challenge.app.example.com",
  "record_value": "ishastra-verification=random-token",
  "http_url": "https://app.example.com/.well-known/ishastra-verification.txt",
  "http_value": "random-token",
  "method": "dns"
}
```

Creating a new challenge for a host replaces its token and clears any earlier
verified state.

## Publish and verify

Publish either:

- a DNS TXT record at `_ishastra-challenge.app.example.com` with the value
  `ishastra-verification=<token>`, or
- the token (or full `record_value`) as plain text at
  `https://app.example.com/.well-known/ishastra-verification.txt`.

Then verify:

```http
POST /api/ownership/verify
Authorization: Bearer $ISHASTRA_API_KEY
Content-Type: application/json

{"host": "app.example.com", "method": "dns"}
```

`method` is `dns` (default) or `http`. A matching proof returns
`"verified": true` and stores the host as verified for the caller's tenant. A
mismatch returns `"verified": false` with a `detail` message and stores
nothing.

DNS checks use Cloudflare's DNS-over-HTTPS endpoint. HTTP checks resolve the
host, reject private or special-use addresses, then request the well-known
file from the pinned public IP with the original Host and SNI and with
redirects disabled. Network errors fail closed.

## List status

```http
GET /api/ownership
Authorization: Bearer $ISHASTRA_API_KEY
```

Returns each host the tenant has challenged, whether it is verified, and the
challenge values still needed to complete it.

## Related

- [Assessments API](assessments.md)
- [Scope Management API](scope-management.md)
- [Threat Model](../security/threat-model.md)
