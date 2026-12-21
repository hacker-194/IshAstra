# External Tool Adapters

IshAstra can run four external tools for deeper checks. These adapters require
the tool binary and the egress gateway. They fail closed when the gateway is not configured.

| ID | Tool | Requires | Asset types | Purpose |
| --- | --- | --- | --- | --- |
| `nmap` | nmap | `nmap` | web, host | TCP connect discovery on explicitly authorized service ports |
| `nuclei` | nuclei | `nuclei` | web | Fixed, non-destructive template checks with JSONL output |
| `nikto` | nikto | `nikto` | web | Bounded web server scan with conservative settings |
| `sqlmap` | sqlmap | `sqlmap` | web, api | Read-only SQL injection detection with explicit high-risk authorization |

All four adapters declare `enforcement = "proxy"`. They use the CONNECT proxy at
`ISHASTRA_GATEWAY_URL` and request a job-bound capability token from the API.
If the gateway is missing or refuses the request, the adapter fails closed.

## Target pinning

- The adapter resolves the target through the scope gate and receives the pinned destination IP.
- **nmap** scans only the authorized ports of the pinned host. If the scope omits `allowed_ports`, only the target URL's port is scanned.
- **nuclei** receives the pinned IP while preserving the original `Host` header and TLS SNI. Redirects are disabled.
- **nikto** receives the pinned IP and authorized virtual host. It does not follow redirects outside the authorized destination.
- **sqlmap** runs in read-only mode. File read/write and OS command execution are disabled. It requires explicit high-risk authorization in the engagement policy or job configuration.

Nmap NSE scripts and nuclei templates are restricted by the bundled allowlist.
Override it only with a reviewed allowlist using `ISHASTRA_TEMPLATE_ALLOWLIST`.

## Availability

An adapter's `available()` method checks whether the binary is on `PATH`.
Missing tools appear as unavailable in `/api/adapters` and are skipped by the registry.
The runtime Docker image installs nmap, sqlmap, nikto, nuclei, and the nuclei templates.

## Isolation and limits

- External tools run as argument arrays with a minimal environment, a hard deadline, and a kill switch.
- In single-host deployments, the tools run on the worker host with the egress proxy enforced at the network layer. They are not OS-sandboxed by default.
- Kubernetes Jobs mode provides separate pods and network policies for worker isolation.
- Host-level firewall rules are optional; see `docs/architecture/EGRESS_ENFORCEMENT.md`.

## References

- [Enforcement Matrix](../scope-gate/enforcement-matrix.md)
- [Egress Enforcement](../architecture/EGRESS_ENFORCEMENT.md)
- [Adapter Architecture](../architecture/adapters.md)
- [Template Allowlist](./template-allowlist.md)
