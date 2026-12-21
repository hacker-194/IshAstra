# Scope Gate Configuration

IshAstra loads its baseline authorization policy from `ISHASTRA_SCOPE_FILE` (defaulting to `scope.example.json`) via `loadScopeFromFile()` in `lib/scope_gate.js`, and persists updates in PostgreSQL (`workspace_state.active_scope`) or local preview memory.

## Example Scope Document (`examples/scopes/staging-web.scope.json`)

```json
{
  "version": 2,
  "program": "Staging Web Application Authorization",
  "authorized_by": "Chief Information Security Officer",
  "authorization_ref": "ENG-2026-STG-001",
  "include": [
    "staging.example.com",
    "*.staging.example.com"
  ],
  "exclude": [
    "payments.staging.example.com"
  ],
  "allowed_ports": [443, 8443],
  "expires_at": "2027-12-31T23:59:59Z"
}
```

See [examples/scopes/](../../examples/README.md) for annotated templates including `nepal-bfsi.scope.json`.

## Supported Fields

| Field | Required | Type | Effect |
|---|---|---|---|
| `program` | Recommended | `string` | Engagement or system name recorded in evidence & UI |
| `authorized_by` | Recommended | `string` | Authorizing executive or CISO name |
| `authorization_ref` | Recommended | `string` | Contract, ticket, or change-control ID |
| `include` | Yes | `string[]` | Exact hostnames or `*.domain` subdomain wildcards |
| `exclude` | No | `string[]` | Hostnames/wildcards always denied, taking precedence over `include` |
| `allowed_ports` | No | `number[]` | Permitted ports (`1..65535`). Defaults to `[80, 443]` when omitted |
| `expires_at` | Recommended | ISO 8601 | Engagement authorization expiration timestamp for governance review |

## Environment Variable

| Variable | Default | Purpose |
|---|---|---|
| `ISHASTRA_SCOPE_FILE` | `scope.example.json` | Initial JSON scope file loaded on startup when DB state is empty |

## Testing & Programmatic Validation (Node.js)

Validate targets directly via the REST API (`POST /api/scope/check`) or in Node.js scripts:

```js
import { checkScopeGate, loadScopeFromFile } from './lib/scope_gate.js';

const { doc } = loadScopeFromFile(process.cwd(), 'examples/scopes/staging-web.scope.json');
console.log(checkScopeGate('https://app.staging.example.com/', doc));
console.log(checkScopeGate('https://payments.staging.example.com/', doc)); // denied
```
