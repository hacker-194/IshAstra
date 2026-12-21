# Scope Gate architecture

The Scope Gate lives in `src/ishastra/security/authorization/scope.py`.
`src/ishastra/core/scope.py` is a compatibility re-export.

## Decision path

`ScopeGate.validate_outbound(target, scope)` performs:

1. `Scope._gate()`: parse the URL, check scheme, host `exclude`/`include`,
   port, expiry, revocation, and `rules_of_engagement.testing_hours`.
2. `Scope._authorize_sync()`: resolve DNS, rate-limit work per host, and judge
   every address. It applies special-use rules, `authorized_networks`,
   `allowed_asns`, and `allowed_countries`.
3. Return a `ValidationResult` with `allowed`, `reason`, `denial_code`, `host`,
   `port`, and `resolved_ips`.

`Scope.destination(target)` returns `(denial_code, reason, Destination | None)`.
`Destination` has four immutable fields:

```python
@dataclass(frozen=True)
class Destination:
    scheme: str
    host: str
    port: int
    ip: str
```

Adapters must connect to `destination.ip` and `destination.port`, and send
`destination.host` as the HTTP `Host` header and TLS server name. They must not
resolve the host again.

`ScopeGate.validate_outbound_async()` also calls `ISHASTRA_SCOPE_JIT_URL` when
configured. A non-200 answer, bad body, timeout, or explicit deny rejects the
target. The local scope is always checked first.

## Isolation between tasks

The active bound scope is held in a `ContextVar`. `scope.bound(scope)` is a
context manager that swaps the scope for one task and restores it afterward:

```python
with bound(scope):
    denial, reason, dest = destination(url)
```

`scope.configure()` installs a process-wide scope for single-organization
deployments. `scope.load(path)` validates a file and installs it atomically.
`parse_scope_document(data)` validates without installing anything.

## Signing

`src/ishastra/core/scope_signing.py` signs the canonical JSON of the scope
document minus its `signature` field with Ed25519. Public keys are Ed25519 JWKs.
Configure verification with `ISHASTRA_SCOPE_JWKS` or
`scope.configure_signing(...)`.

When a JWKS is configured, unsigned documents are refused. When a document is
signed, verification checks the key ID, signature, `issued_at` age against
`ISHASTRA_SCOPE_MAX_AGE_SECONDS`, and optional `expires_at`. Private keys must
stay off the server.

## Observer and metrics

`scope.set_observer(callback)` installs a callback called as
`callback(url, denial, reason)` for each gate decision. `set_observer(None)`
restores the default. The proof layer uses this to record decisions.

`Scope._record_decision()` increments:

- `ishastra_scope_gate_decisions_total{decision,reason,tenant}`
- `ishastra_scope_gate_decision_duration_seconds{decision}`

Metrics are served at `/api/metrics` with an admin API key; they are not on an
unauthenticated `/metrics` path.

## Model check

`docs/tla/JudgeAddresses.tla` models the address authorization rules, including
inheritance narrowing, expiry/revocation, special-use addresses, IPv6-embedded
IPv4 forms, and authorized networks. `docs/tla/invariant-test-map.md` maps each
invariant to Python tests. Run TLC with:

```bash
cd docs/tla
java -jar tla2tools.jar -config JudgeAddresses.cfg -workers auto JudgeAddresses.tla
```

The recorded run is in `docs/tla/model-check-results.txt`. That model does not
cover HTTP redirects, the egress gateway, capability tokens or adapters; a
separate bounded safety model (`LeaseFencing.tla`) covers worker lease epochs,
capability-token fields and the gateway accept check. Neither model covers
liveness, real clocks, etcd/Patroni consensus, SQL or network partitions.

## Tests

- `tests/unit/test_scope.py`
- `tests/unit/test_scope_gate.py`
- `tests/security/test_scope_gate_adversarial.py`
- `tests/unit/test_scope_intel.py`

Run them with:

```bash
pytest -q --no-cov tests/unit/test_scope.py tests/unit/test_scope_gate.py tests/unit/test_scope_intel.py tests/security/test_scope_gate_adversarial.py
```

## Related

- [Scope Gate configuration](../scope-gate/configuration.md)
- [Policies](../scope-gate/policies.md)
- [Break Glass](../scope-gate/break-glass.md)
- [TLA+ Verification](../scope-gate/tla-verification.md)
- [Threat model](../security/threat-model.md)
