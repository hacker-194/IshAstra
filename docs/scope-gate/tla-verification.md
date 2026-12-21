# Scope Gate Verification & TLA+ Models

`docs/tla/JudgeAddresses.tla` and `docs/tla/LeaseFencing.tla` preserve formal TLA+ safety specifications of IshAstra's default-deny host/CIDR/port authorization design. They model the policy design abstractions rather than executing the Node.js runtime directly.

## Runtime Verification (`tests/*.test.js`)

In the active Node.js 22 platform, scope enforcement invariants are tested directly against `lib/scope_gate.js` and `lib/ssrf_guard.js` via `npm test`:

- **Default-Deny & Empty Scope Rejection**: `tests/scope_gate.test.js`, `tests/ha_core.test.js`
- **Exclusion Precedence (`exclude` overrides `include`)**: `tests/scope_gate.test.js`
- **Case Normalization, Trailing Dots, IPv6 Brackets & Allowed Ports**: `tests/scope_gate.test.js`
- **Special-Use / Metadata / Private IP SSRF Refusal**: `tests/ha_core.test.js`
- **HTTP `403` Enforcement & Audit Logging**: `tests/api_integration.test.js`

Run the TLA+ model checker optionally with `tla2tools.jar`:

```bash
cd docs/tla
java -jar tla2tools.jar -config JudgeAddresses.cfg -workers auto JudgeAddresses.tla
```

See [Scope Gate Concepts](concepts.md) and [Testing Guide](../contributing/testing.md).
