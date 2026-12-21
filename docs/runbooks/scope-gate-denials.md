# Runbook: high Scope Gate denial rate

**Alert:** high rate of `ishastra_scope_gate_decisions_total{decision="blocked"}`
**Severity:** Warning
**Owner:** Platform

## Symptoms

- Assessments fail with `out_of_scope`, `resolution_failed`,
  `policy_unavailable`, or `roe_violation`.
- The API returns HTTP 422 for a target.
- `ishastra_scope_gate_decisions_total{decision="blocked"}` rises.

## Investigate

### 1. Check the decision metric by reason

```bash
kubectl exec -n ishastra-system deploy/ishastra-api -- \
  curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  localhost:8000/api/metrics | grep ishastra_scope_gate_decisions_total
```

The metric labels are `decision`, `reason`, and `tenant`.

### 2. Check the active scope

```bash
curl -fsS -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  http://localhost:8000/api/scope
```

The response shows the policy the caller is judged against. If
`configured` is false, add or repair a scope and restart the API.

### 3. Test one target with the real gate

```bash
python - <<'PY'
from pathlib import Path
from ishastra.security.authorization.scope import ScopeGate, load

scope = load("scope.json")
if scope is None:
    raise SystemExit("scope.json not found")
result = ScopeGate.validate_outbound("https://target.example.com/", scope)
print(result.allowed, result.denial_code, result.reason)
PY
```

### 4. Check logs and worker state

```bash
kubectl logs -n ishastra-system -l app=ishastra-api --tail=500 | grep -i "scope\|denied" | head -40
kubectl logs -n ishastra-system -l app=ishastra-worker --tail=500 | grep -i "denied" | head -40
```

## Common causes

| Denial | Cause | Fix |
| --- | --- | --- |
| `out_of_scope` mentions host or include/exclude | Host not in `include`, or blocked by `exclude` | Correct the scope file and restart |
| `out_of_scope` mentions address or network | Resolved IP is outside `authorized_networks` or is special-use | Authorize the narrow CIDR if intended |
| `out_of_scope` mentions port | Port not in `allowed_ports` | Add the port only if authorized |
| `out_of_scope` mentions ASN or country | Address is not in `allowed_asns` / `allowed_countries` | Check intel data and allowlists |
| `policy_unavailable` | Missing ASN/country lookup, or `ISHASTRA_SCOPE_JIT_URL` failed | Provision `ISHASTRA_SCOPE_INTEL_FILE` or repair the JIT service |
| `resolution_failed` | DNS timeout or no answer | Check DNS and resolver capacity |
| `roe_violation` | Current UTC time is outside `testing_hours` | Run inside the authorized window |
| Scope load fails with a signature or JWKS error | Scope file was changed after signing, or the JWKS does not match | Re-sign the scope and publish the correct `ISHASTRA_SCOPE_JWKS` file |

## Escalation

1. Platform on-call.
2. Security owner if a production assessment is blocked or scope is wrong.

## Related

- [Scope Gate concepts](../scope-gate/concepts.md)
- [Scope Gate configuration](../scope-gate/configuration.md)
- [Monitoring](../deployment/monitoring.md)
