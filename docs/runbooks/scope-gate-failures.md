# Scope Gate Failures Runbook

Use this runbook to investigate repeated HTTP `403` denials or suspected credential misuse on `/api/assess`.

## 1. Inspect Recent Denials in the Audit Chain

```bash
curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  "http://127.0.0.1:3000/api/audit/export?format=ndjson&limit=200" \
  | grep scope_gate_denied
```

Check `actor` (tenant/API key ID) and `target` across denied records.

## 2. Verify Active Scope Configuration

```bash
curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  http://127.0.0.1:3000/api/scope
```

Confirm `include`, `exclude`, and `allowed_ports` match the signed engagement reference (`authorization_ref`).

## 3. Mitigations

- **Compromised tenant API key**: Revoke the API key via `/api/auth/api-keys` (or delete the record in `workspace_records` / issue a fresh key) and verify no unauthorized jobs exist.
- **Misconfigured tenant scope**: Update the authorized scope via `POST /api/scope` or update `ISHASTRA_SCOPE_FILE` and confirm via `POST /api/scope/check`.
- **Unit regression check**: Run `npm test` (`tests/scope_gate.test.js` and `tests/api_integration.test.js`).
