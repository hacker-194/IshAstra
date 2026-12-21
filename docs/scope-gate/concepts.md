# Scope Gate concepts

IshAstra enforces explicit authorization on every assessment target flow that
uses the gate (built-in adapters and external tools through the gateway). The
default is deny. Platform outbound paths and enabled plugins are not all routed
through the gate.

## The problem

A scanner that connects before checking authorization can reach internal
services, cloud metadata, or another tenant's systems. It can also lose the
evidence of who authorized the scan.

## The rule

Every built-in adapter asks the gate before it connects. The gate checks:

1. **Target syntax and host policy.** Scheme must be `http` or `https`. The host
   must match `include` and must not match `exclude`. Ambiguous URLs are
   refused: credentials, backslashes, percent-encoded hosts, control
   characters, and invalid hostnames.
2. **Port and scope state.** The port must be allowed. The scope must be valid:
   not expired, not revoked, and inside `rules_of_engagement.testing_hours` when
   configured.
3. **DNS and address policy.** Resolve the host and check every returned
   address. A host is denied if any address fails.
   - Special-use addresses are denied unless `authorized_networks` explicitly
     covers them.
   - When `authorized_networks` is set, every address must fall inside one of
     its CIDRs.
   - When `allowed_asns` or `allowed_countries` is set, the lookup must answer
     and the answer must be allowed. Missing data denies.
4. **Pinned destination.** The gate returns one `Destination` with `scheme`,
   `host`, `port`, and `ip`. Adapters connect to that IP and port and keep the
   original host for the `Host` header, TLS SNI, and certificate checks.

## DNS rebinding

The gate resolves once and validates every address before returning a pinned
destination.

```
example.com resolves to [10.0.0.1, 169.254.169.254, 127.0.0.1]
Authorized networks: 10.0.0.0/8
10.0.0.1       -> allowed by network
169.254.169.254 -> denied (special-use, not authorized)
Result: the whole host is denied
```

The adapter then connects to the pinned IP, not to a fresh DNS answer.

## Special-use addresses

Loopback, private, link-local, multicast, unspecified, reserved, and IPv6
transition addresses that embed a special-use IPv4 address are denied unless
their network is listed in `authorized_networks`.

See [Policies](policies.md) for examples.

## Multiple scopes in one process

The engine supports a global scope for one-organization deployments and bound
scopes for individual tasks. Use `scope.bound(scope)` around a job:

```python
from ishastra.security.authorization.scope import ScopeGate, bound

with bound(scope):
    result = ScopeGate.validate_outbound(target, scope)
```

`bound` stores the scope in a `ContextVar`, not a global variable. A task cannot
read another task's bound scope. Always use the context manager so the scope is
restored on exceptions.

For the process-wide policy, use `scope.configure()` or `scope.load()`.

## Gate observer

The gate emits one event for each decision through a callback registered with
`scope.set_observer()`. The callback receives the target URL, denial code, and
reason. The proof and audit layers use this hook to record decisions. There is
no built-in receipt signer inside `scope.py`.

## Denials

A denied target returns `ValidationResult(allowed=False, denial_code=...,
reason=...)`. Common denial codes are:

- `out_of_scope`: host, port, address, ASN, or country not allowed.
- `resolution_failed`: DNS timeout or no answer.
- `policy_unavailable`: required ASN/country data, or optional JIT policy
  service, is missing or failed.
- `roe_violation`: outside configured testing hours.

## Model checking

The address decision is specified and checked in TLA+; see
[TLA+ verification](tla-verification.md). The model checks the policy core. It
does not prove the whole application.

## Related

- [Configuration](configuration.md)
- [Policies](policies.md)
- [Break Glass](break-glass.md)
- [TLA+ Verification](tla-verification.md)
