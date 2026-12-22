# Scope Management API

The Scope Gate judges every assessment target against the active scope
document (`ISHASTRA_SCOPE_FILE`, default `scope.example.json`). The API can
read the active scope, replace it at runtime, and test a target against it.

## Get the active scope

```http
GET /api/scope
Authorization: Bearer $ISHASTRA_API_KEY
```

```json
{
  "configured": true,
  "mode": "global",
  "source": "scope.example.json",
  "program": "Sample Bank Assessment",
  "authorized_by": "CISO",
  "authorization_ref": "AUTH-2026-001",
  "include": ["api.examplebank.com"],
  "exclude": ["test.examplebank.com"],
  "authorized_networks": [],
  "allowed_ports": [443],
  "allow_broad_networks": false
}
```

When no scope is configured, `configured` is `false` and every target is
denied.

## Update the active scope

```http
POST /api/scope
Authorization: Bearer $ISHASTRA_API_KEY
Content-Type: application/json

{
  "program": "Q1 Bank VAPT",
  "authorized_by": "CISO",
  "authorization_ref": "AUTH-2026-001",
  "include": ["api.examplebank.com", "*.examplebank.com"],
  "exclude": ["test.examplebank.com"],
  "allowed_ports": [80, 443],
  "authorized_networks": []
}
```

The request must include at least one host pattern. The updated scope is saved
to the workspace store and recorded in the audit log as `scope_updated`.

## Check a target

```http
POST /api/scope/check
Authorization: Bearer $ISHASTRA_API_KEY
Content-Type: application/json

{ "target": "https://api.examplebank.com/health" }
```

The response reports `allowed`, the matched decision reason, and the scope
source.

## Scope document format

See `scope.example.json` and the
[Scope Gate concepts](../scope-gate/concepts.md) for include/exclude wildcard
rules, allowed ports, and expiry behavior.
