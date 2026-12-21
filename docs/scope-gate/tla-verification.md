# TLA+ model checking

The address authorization decision is modeled in `docs/tla/JudgeAddresses.tla`
and checked with TLC. The model covers the policy core only. It does not prove
the Python code or the whole platform.

## What the model covers

The scope record in `JudgeAddresses.tla` contains the same decisions the Python
policy makes for address checks:

- `inc` and `exc` host patterns
- `nets` authorized CIDRs
- `ports` allowed ports
- `asns` and `countries` allowlists
- `broad` broad-network override
- `revoked` and `expires`

It models IPv4, IPv6, IPv4-mapped IPv6, NAT64, 6to4, and Teredo addresses.

## Invariants

| Invariant | Meaning | Python evidence |
| --- | --- | --- |
| `NarrowingInvariant` | An inherited scope never allows more than its parent. | `tests/unit/test_scope.py`, `tests/unit/test_scope_intel.py` |
| `ExpiryInvariant` | Expired or revoked scopes deny. | `tests/unit/test_scope.py`, `tests/security/test_scope_gate_adversarial.py` |
| `PinInvariant` | A pinned destination comes from the validated resolution set. | `tests/security/test_scope_gate_adversarial.py` |
| `DefaultDenyInvariant` | An empty include cannot allow traffic. | `tests/unit/test_scope_gate.py` |
| `SpecialUseInvariant` | Special-use addresses are denied unless explicitly authorized. | `tests/unit/test_scope_gate.py`, `tests/security/test_scope_gate_adversarial.py` |
| `AuthorizedNetworkInvariant` | An authorized network address is allowed when no other check denies it. | `tests/unit/test_scope_gate.py`, `tests/security/test_scope_gate_adversarial.py` |

The full mapping is in `docs/tla/invariant-test-map.md`.

## Run the model check

Download `tla2tools.jar` and run:

```bash
cd docs/tla
java -jar tla2tools.jar -config JudgeAddresses.cfg -workers auto JudgeAddresses.tla
```

The checked-in output is `docs/tla/model-check-results.txt`: 21,458,641 states
generated, 116,550 distinct states, no errors. That result is from 2026-11-18.
Re-run TLC if you change the spec.

## Second model: worker lease, capability tokens and egress gateway

`docs/tla/LeaseFencing.tla` with `LeaseFencing.cfg` models the safety design for
worker lease fencing epochs, job claim/reclaim/completion, capability-token
fields and the egress gateway accept check. Checked-in result
(`docs/tla/worker-egress-model-check-results.txt`, 2026-12-20): 3,803,303
states generated, 325,619 distinct states, no errors, depth 12. It checks
`GatewayOnlyCurrentLease`, `CompletionOnlyCurrentLease`,
`NoDuplicateCompletion`, `TokenEpochNotAhead` and `DoneImpliesCompletion`.

That model is safety-only. It does not check liveness/fairness, real clocks,
etcd/Patroni consensus, PostgreSQL SQL, network partitions, token signing keys,
revocation lists, redirects or adapter behavior.

## What is outside both models

TLC does not cover:

- liveness, fairness, timing or real failure detectors
- Patroni/etcd consensus and actual PostgreSQL replication
- HTTP redirect handling
- adapter behavior and scanner processes
- multi-tenant API access control
- break-glass CLI signing and key management

The state counts are evidence about these bounded models, not production
verification. Other areas rely on unit, adversarial, PostgreSQL integration and
Patroni failover tests. No automated proof covers the whole system.
