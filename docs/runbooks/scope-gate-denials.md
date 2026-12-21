# Runbook: Scope Gate Denials

Triggered when `POST /api/assess` returns HTTP `403` and logs `scope_gate_denied` to `audit_entries`.

## 1. Inspect the Active Scope & Recent Denials

```bash
# View active scope allowlist/exclusions
curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  http://127.0.0.1:3000/api/scope

# Stream recent scope_gate_denied audit events
curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  "http://127.0.0.1:3000/api/audit/export?format=ndjson&limit=50" \
  | grep scope_gate_denied
```

## 2. Test a Specific Target Safely

```bash
curl -fsS -X POST http://127.0.0.1:3000/api/scope/check \
  -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"target": "https://staging.example.com/"}'
```

## Common Causes & Fixes

| Reason Message | Cause | Resolution |
|---|---|---|
| `Target host ... is outside authorized scope include list` | Hostname missing from `include`, or apex domain supplied where only `*.domain` wildcard exists | Add exact host or wildcard to `include` only after written authorization |
| `Target host ... is explicitly excluded by ...` | Matches `exclude` entry (exclusions override `include`) | Keep excluded if sensitive (e.g. prod/payments) or update scope document |
| `Port ... is not in allowed_ports` | Non-standard destination port not listed in `allowed_ports` | Add port only if explicitly approved |
| `Unsupported protocol` | Target uses `ftp://`, `file://`, etc. | Use `http://` or `https://` |

## Verify

Run `npm test` (`tests/scope_gate.test.js`) before shipping any custom edits to `lib/scope_gate.js`.
