# Template Allowlist for External Scanners

IshAstra restricts external scanners (Nuclei, Nmap NSE) to a curated,
non-destructive template set. The Nuclei and Nmap adapters validate the
allowlist at startup: unlisted templates are not passed to the tool.

## Why it matters

Running Nuclei directly can be fine, but each tool then needs its own target
and template configuration, egress control, logging and evidence process.
IshAstra adds a shared authorization gate and records what ran. It does not
claim that other scanners lack scope or template controls. Burp, Tenable and
other tools have their own controls; the claim here is the combination of a
separate default-deny gate, pinned DNS, signed evidence and offline
verification.

## Default Nuclei allowlist (v4.0)

Located at `src/ishastra/data/template_allowlist.yaml`:

```yaml
nuclei:
  - "http/exposures/configs"          # Config files, .git, .env, backups
  - "http/exposures/tokens"           # API keys, JWTs, secrets in responses
  - "http/vulnerabilities/cve-2024-*" # 2024 CVEs only (bounded)
  - "http/misconfiguration/*"         # Security headers, CORS, CSP
  - "http/cves/2024/*"                # 2024 CVE directory
  - "http/technologies/*"             # Tech fingerprinting

nmap:
  - "http-title"
  - "http-headers"
  - "ssl-cert"
  - "ssl-date"
  - "ssh-hostkey"
  - "banner"
  - "dns-zone-transfer"
  - "ftp-anon"
  - "http-server-header"
  - "http-methods"
```

### Excluded by design

| Category | Reason |
|----------|--------|
| `interactsh` / `oob` callbacks | Requires an external listener; conflicts with air-gapped use and egress policy |
| Fuzzing templates (`/fuzz/`) | Unbounded request volume, potential DoS |
| Exploit/POC templates (`/exploits/`) | State-changing, not read-only |
| Brute-force / auth bypass | Credential attacks; outside the read-only assessment scope |
| Network/TCP templates outside HTTP | Lateral movement risk |
| CVEs older than 2024 | Coverage is bounded; operators can add a reviewed range with `ISHASTRA_TEMPLATE_ALLOWLIST` |

## Customizing the allowlist

1. Copy the default YAML and set `ISHASTRA_TEMPLATE_ALLOWLIST=/path/to/custom.yaml`.
2. Keep only read-only, non-interactive templates approved by your change
   control process.
3. Restart workers after changing the file.

If the allowlist yields zero allowed templates, the adapter reports
`unavailable`; the job records incomplete coverage rather than silently
running without templates.

## Enforcement architecture

```
Worker
  └─ adapter.assess()
       ├─ checked_destination(target) -> Scope Gate layer 1/2/3
       ├─ template_allowlist validation
       ├─ external tool with only allowed -t/scripts arguments
       └─ egress gateway validates capability token per connection
```

The worker runs untrusted scanner output through bounded parsing. External
tools are not sandboxed per job in the Compose baseline; use Kubernetes Jobs
with a verified NetworkPolicy when you need per-job isolation.

## Compliance mapping status

**UNVERIFIED.** Earlier drafts of this page listed NRB directive numbers, NTA
byelaw sections and NCSP control IDs for each template category. Those
citations were not verified against primary texts and are removed. Primary
sources checked on 2026-12-19:

- **NRB Cyber Resilience Guidelines 2023** §§145–147 and 156: vulnerability
  scanning/assessment on a regular basis and penetration testing regularly and
  after major updates/deployment. No quarterly rule is stated.
- **NTA Cyber Security Byelaw 2077 (2020)** clauses 54–55: penetration testing
  and vulnerability assessment every three months; annual IS audit.

NCSP mappings are not verified. Do not cite this allowlist as a legal
compliance mapping. The `ishastra evidence` command emits framework-labelled
evidence packs, but its control IDs are internal labels and are not regulator
approved.

## FAQ

### Can we add our own Nuclei templates?
Yes, with `ISHASTRA_TEMPLATE_ALLOWLIST`. Templates must be read-only,
non-interactive and reviewed by your change control process. The allowlist and
adapter execution are recorded in job evidence; template-level audit trail is
not yet a separate feature.

### What if a new CVE drops tomorrow?
Update the allowlist YAML and restart workers. The pattern `cve-2024-*`
includes new 2024 CVEs; for 2025+ add a reviewed range.

### Does this limit detection coverage?
Yes. It trades template coverage for bounded, auditable execution. Confirm the
coverage limits against your engagement requirements.

### How does this compare to running Nuclei in a container?
A container provides process and network isolation. IshAstra adds a shared
authorization gate and signed evidence, but the Compose baseline does not
isolate each assessment in a container. Use both when both are needed.

## Files

| File | Purpose |
|------|---------|
| `src/ishastra/data/template_allowlist.yaml` | Bundled default allowlist |
| `src/ishastra/core/template_allowlist.py` | Validation logic |
| `src/ishastra/core/adapters.py` | NucleiAdapter, NmapAdapter enforcement |
| `ISHASTRA_TEMPLATE_ALLOWLIST` | Env var for custom allowlist path |

## See also

- [External tool adapters](../adapters/external.md)
- [Enforcement matrix](../scope-gate/enforcement-matrix.md)
- [Egress enforcement](../architecture/EGRESS_ENFORCEMENT.md)
- [Compliance overview](../compliance/nist.md)
