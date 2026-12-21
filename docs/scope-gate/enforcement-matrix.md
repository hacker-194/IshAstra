# Enforcement Matrix

This document records how each adapter enforces the scope gate. The gate validates
*before* any connection is made; adapters must re-check or fail closed.

> **Production boundary:** this matrix describes adapter and gateway
> components, not a per-assessment container guarantee. PostgreSQL queue
> consumers issue job-bound gateway capability tokens. Compose direct target
> egress is blocked and tools must use the gateway. Assessments share the
> Compose process; Kubernetes Jobs provide separate pods and a NetworkPolicy.

## Adapter Enforcement Summary

| Adapter ID | Type | Enforcement | Gateway Required | Notes |
|------------|------|-------------|------------------|-------|
| `ishastra-http` | In-process HTTP | `none` | No | In-process scope gate; connects only to pinned IP |
| `ishastra-crawl` | In-process HTTP | `none` | No | In-process scope gate; connects only to pinned IP |
| `ishastra-dynamic-validation` | In-process HTTP | `none` | No | In-process scope gate; connects only to pinned IP |
| `ishastra-openapi` | In-process HTTP | `none` | No | In-process scope gate; connects only to pinned IP |
| `ishastra-authz` | In-process HTTP | `none` | No | In-process scope gate; connects only to pinned IP |
| `ishastra-ssrf-oob` | In-process HTTP | `none` | No | In-process scope gate; connects only to pinned IP; OOB callbacks via gateway |
| `ishastra-git-exposure` | In-process HTTP | `none` | No | In-process scope gate; connects only to pinned IP |
| `ishastra-tcp` | In-process TCP | `none` | No | In-process scope gate; connects only to pinned IP from `checked_destination()` |
| `nmap` | External tool | `proxy` | **Yes** | `--proxies <gateway>`; refuses without gateway |
| `nuclei` | External tool | `proxy` | **Yes** | Uses proxy via scoped HTTP client internally; no direct proxy flag |
| `nikto` | External tool | `proxy` | **Yes** | `-useproxy <gateway>`; refuses without gateway |
| `sqlmap` | External tool | `proxy` | **Yes** | `--proxy <gateway>`; refuses without gateway; requires high-risk auth |
| `tcp-port-scanner` | Out-of-process plugin | `proxy` | **Yes** | Disabled by default; loads only with `ISHASTRA_ALLOW_PLUGINS=1`. Requires `gateway_url` in context; fails closed without it |

## Enforcement Definitions

| Enforcement | Meaning |
|-------------|---------|
| `firewall` | Optional host-level egress filtering plan (`security/egress/firewall.py`) combined with the in-process scope re-check. No adapter currently declares this mode; enable the host firewall or a network policy when you need a hard egress boundary. |
| `proxy` | Egress gateway CONNECT proxy. The adapter adds the gateway URL to its command line (nmap `--proxies`, nikto `-useproxy`, sqlmap `--proxy`). **Fail-closed**: if no gateway URL is configured, the adapter does not execute. The gateway also requires a valid capability token; PostgreSQL queue workers supply a short-lived, job-bound token. |
| `none` | No network-layer boundary enforced by the adapter itself. Allowed for in-process adapters that enforce the scope gate and connect only to the pinned IP, and for internal adapters that make no network calls. **Not permitted for external tools.** |

## Fail-Closed Guarantee

All adapters with `enforcement = "proxy"` refuse to execute when no gateway URL
is available. This prevents a missing-URL bypass, but it does not mean that
setting the URL alone provides end-to-end production authorization.

### Verification Tests

| Test | Verifies |
|------|----------|
| `tests/unit/test_adapters.py::TestExternalToolGatewayRequired::test_nmap_refuses_without_gateway` | Nmap raises `AdapterError("gateway")` when context lacks `gateway_url` |
| `tests/unit/test_adapters.py::TestExternalToolGatewayRequired::test_nikto_refuses_without_gateway` | Nikto raises `AdapterError("gateway")` when context lacks `gateway_url` |
| `tests/unit/test_adapters.py::TestExternalToolGatewayRequired::test_sqlmap_refuses_without_gateway` | Sqlmap raises `AdapterError("gateway")` when context lacks `gateway_url` |
| `tests/unit/test_plugin_runner.py::TestTCPScannerPlugin::test_tcp_scanner_plugin_requires_gateway_fail_closed` | TCP port scanner plugin returns `INTERNAL_ERROR` with "egress gateway required" when context lacks `gateway_url` |

## Gateway Configuration

The gateway URL is provided via:

1. **Environment variable** (for configured adapter execution): `ISHASTRA_GATEWAY_URL=http://gateway:8080`
2. **Job context** (testing/per-job): `{"gateway_url": "http://gateway:8080"}`

The job execution code in `src/ishastra/core/jobs.py` reads `ISHASTRA_GATEWAY_URL` from the environment and adds it to the adapter context.

## External Tool Proxy Behavior

| Tool | Proxy Flag | Gateway Role |
|------|------------|--------------|
| nmap | `--proxies <url>` | CONNECT proxy for TCP scans; gateway resolves hostname and applies scope check |
| nikto | `-useproxy <url>` | HTTP CONNECT proxy; gateway resolves hostname and applies scope check |
| sqlmap | `--proxy <url>` | HTTP CONNECT proxy; gateway resolves hostname and applies scope check |
| tcp-port-scanner | (plugin protocol) | Plugin receives `gateway_url` in context; must use CONNECT proxy for scans |

## Plugin Authoring Requirements

Plugins that make outbound connections **must**:

1. Declare `enforcement = "proxy"` in their contract
2. Require `gateway_url` from the context in `assess()`
3. Raise an error (fail closed) if `gateway_url` is not provided
4. Use the gateway for all outbound connections (CONNECT proxy for TCP, HTTP proxy for HTTP)

Example from `src/ishastra/plugins/template.py`:

```python
class MyAdapter(AdapterBase):
    id = "my-custom-adapter"
    enforcement = "proxy"  # Required for external tools

    def assess(self, target, timeout, cancel, context=None):
        gateway_url = (context or {}).get("gateway_url")
        if not gateway_url:
            raise RuntimeError(f"{self.id}: egress gateway required; set ISHASTRA_GATEWAY_URL")
        # Use gateway_url for all connections...
```

## Historical Note

Before the egress enforcement work (2026-11-25), `nmap`, `nikto`, and `sqlmap` would fall back to direct connections when no gateway was configured. The `tcp-port-scanner` plugin and plugin template defaulted to `enforcement = "none"`. This was a known enforcement gap. Since 2026-11-25, all external tools fail closed.