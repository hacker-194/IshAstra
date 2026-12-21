# Egress & Outbound Enforcement

IshAstra enforces two complementary outbound security boundaries in **Node.js 22 (`lib/scope_gate.js`, `lib/ssrf_guard.js`, `server.js`)**:

1. **Assessment Authorization (`checkScopeGate`)**: Every assessment target passes default-deny validation against `exclude`, `include`, and `allowed_ports` before work starts (`403` + audited `scope_gate_denied` on denial).
2. **SSRF Guard (`validateExternalUrl` & `runSafeHeaderProbe`)**: Webhook endpoints, integration sinks (Jira, GitHub, GitLab, Slack), and Trust Passport live HTTP header probes restrict schemes to `http:`/`https:`, resolve DNS ahead of fetch, block loopback, RFC 1918 private subnets, carrier-grade NAT (`100.64.0.0/10`), link-local / ULA IPv6 ranges, numeric IP tricks, and cloud metadata (`169.254.169.254`), and disable HTTP redirects (`redirect: 'manual'`).

## Deployment Network Hardening

- **Container & Compose (`docker-compose.yml`, `examples/docker-compose.postgres.yml`)**: Run as non-root `node` inside `node:22-alpine` with read-only root filesystem options and PostgreSQL isolated on an internal Docker network.
- **External Scanner Binaries (`lib/adapters.js`)**: When external tools (`nmap`, `nuclei`, `nikto`, `sqlmap`) are not installed in the container, `evaluateAdapterRuns()` reports them `unavailable` (`partial: true`) rather than claiming coverage.

## Automated Tests (`npm test`)

- `tests/scope_gate.test.js` & `tests/ha_core.test.js` — Scope normalization, exclusions, ports, and SSRF metadata/private-IP blocking
- `tests/api_integration.test.js` — Live Express API `403` enforcement & CI smoke SSRF verification
