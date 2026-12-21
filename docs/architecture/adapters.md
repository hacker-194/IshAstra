# Adapter Architecture

Adapters are the only code path that connects to assessment targets. The
registry builds and validates adapters at import time.

## Components

- `src/ishastra/core/adapter_base.py`: `Adapter`, `AdapterResult`, adapter exceptions, `checked_destination()`, and `validate_contract()`
- `src/ishastra/core/adapters.py`: built-in adapters, external tool runners, registry, profiles, and plugin loading
- `src/ishastra/core/crawler.py`, `exposure.py`, `ports.py`: built-in detector modules
- `src/ishastra/core/plugin_runner.py`: out-of-process plugin runner
- `src/ishastra/plugins/`: built-in plugin files and protocol template

## Execution flow

1. A job chooses a profile from `PROFILES` with `select(profile)`.
2. The job execution path checks the target through the scope gate and pins the destination.
3. Each adapter's `assess()` runs with a timeout, a cancel event, and shared job context.
4. Every outbound connection in a built-in adapter calls `checked_destination()`. The scope gate re-checks the host, authorized network, port, and pinned address. Plugins are outside this contract.
5. The adapter returns `AdapterResult(findings, notes, partial)`. If `partial` is true, the job records `PARTIAL` coverage.
6. Findings carry severity, confidence, verification, evidence, and detector metadata. They are redacted and normalized before storage or export.

## Enforcement modes

| Mode | How it works | Built-in examples |
| --- | --- | --- |
| `none` | In-process scope check and pinned destination; no external gateway | HTTP, crawler, dynamic validation, OpenAPI, authorization diff, SSRF OOB, Git exposure, TCP |
| `proxy` | External tool requires the egress gateway and fails closed when it is missing | nmap, nuclei, nikto, sqlmap |
| `firewall` | Host firewall rules are required; optional plan only | none |

In-process adapters do not use the CONNECT proxy. External tools use the proxy
and fail closed without it. See the
[Enforcement Matrix](../scope-gate/enforcement-matrix.md).

## External tools

- Tools run as argument arrays with a minimal environment, a hard deadline, and a kill switch.
- Adapters pass the pinned destination IP. Where needed, they preserve the authorized `Host` header and TLS SNI, and disable redirects.
- The bundled template allowlist limits nuclei templates and nmap NSE scripts.
- In single-host deployments, external tools run on the worker host. Kubernetes Jobs mode can isolate them in separate pods. OS-level sandboxing is not enabled by default.

## Plugins

- Entry-point plugins require `ISHASTRA_ALLOW_PLUGINS=1`.
- Built-in adapter IDs cannot be replaced by plugins.
- Out-of-process plugins use executable `.py` files and the stdin/stdout JSON protocol.
- In-process plugins have the same privileges as the application.

## Testing

The adapter behavior is covered by:

- `tests/unit/test_adapters.py`
- `tests/unit/test_adapter_plugins.py`
- `tests/security/test_scope_gate_adversarial.py`
- `tests/unit/test_repository_consistency.py`

See [Built-in Adapters](../adapters/built-in.md), [Custom Adapters](../adapters/custom.md),
and the [Adapter SDK Reference](../adapters/sdk.md).
