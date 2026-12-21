# Standalone Scope Gate

`ishastra.gate` is a small public API for using the Scope Gate without the
FastAPI app, database, worker, or queue. Importing it loads only the scope
authorization module, not platform dependencies.

## Public API

```python
from ishastra.gate import (
    Destination,
    Scope,
    ScopeGate,
    ValidationResult,
    active,
    bound,
    check,
    configure,
    configure_signing,
    current,
    destination,
    is_special_use,
    load,
    observing,
    parse_scope_document,
    validate_scope_file,
)
```

- `configure(...)` builds a `Scope` in memory from scope fields.
- `load(path)` loads and validates a JSON scope document (with signing
  enforcement when `configure_signing(...)` is active).
- `bound(scope)` and `active()` bind a scope to the current task context.
- `check(url)`, `destination(url)` and `ScopeGate.validate_outbound(url, scope)`
  return allow/deny decisions and, on allow, a pinned `Destination`.
- `validate_scope_file(path)` and `parse_scope_document(...)` validate without
  running an assessment.
- `configure_signing(jwks, max_age=...)` enables Ed25519 scope signature and
  age checks in addition to the structural policy checks.

A caller must stop when the result is denied. `validate_outbound` resolves DNS
and checks every resolved address; the returned destination pins the IP to
use. It is not an HTTP client and does not spawn scanners.

## Example

```python
from ishastra.gate import ScopeGate, configure

scope = configure(
    program="Standalone gate example",
    authorized_by="Example operator",
    authorization_ref="EXAMPLE-001",
    include=["example.com"],
    allowed_ports=[443],
)

result = ScopeGate.validate_outbound("https://out-of-scope.example/", scope)
if not result.allowed:
    print(result.denial_code, result.reason)
```

Run the checked-in example:

```bash
python examples/standalone_gate.py https://out-of-scope.example/
```

Exit status `2` means blocked. The negative test is
`tests/unit/test_standalone_gate.py::test_standalone_program_is_blocked_from_out_of_scope_target`.
Another test in the same file proves importing `ishastra.gate` does not load
`fastapi`, `starlette`, `sqlalchemy`, `ishastra.api`, or `ishastra.core.store`.

## Limits

The standalone API checks scope and DNS-pinned destinations for requests that
call it. It cannot stop code that ignores it or opens sockets directly. Use the
egress gateway, firewall or network policy when code in the same process is
untrusted. See [Threat model](../security/threat-model.md).
