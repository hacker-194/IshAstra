# Built-in Adapters

IshAstra ships twelve built-in adapters and one built-in plugin (`tcp-port-scanner`).
Every built-in adapter checks the scope gate before it connects to a target. Enabled plugins are outside this enforcement.

## Adapter contracts

Built-in adapters inherit from `Adapter` in `src/ishastra/core/adapter_base.py`.
Each adapter declares `id`, `version`, `asset_types`, `requires`, `protocols`,
`scan_modes`, `enforcement`, and `timeout`. The registry calls
`validate_contract()` at import time.

Enforcement values:

- `none`: the adapter runs in the API process and uses `checked_destination()`
  for each outbound connection.
- `proxy`: the adapter must use the configured egress gateway and fails closed
  when the gateway is not available.
- `firewall`: the adapter relies on host firewall rules. No built-in adapter uses this value.

## Built-in adapters

| ID | Class | Asset types | Enforcement | Requires | Purpose |
| --- | --- | --- | --- | --- | --- |
| `ishastra-http` | `HTTPAdapter` | web | none | - | HTTP response, header, cookie, and URL indicator checks; redirects are not followed |
| `ishastra-crawl` | `CrawlerAdapter` | web | none | - | Bounded same-origin crawl; publishes discovered URLs to later adapters |
| `ishastra-dynamic-validation` | `DynamicValidationAdapter` | web | none | - | Low-impact redirect and database-error indicators with bounded GET requests |
| `ishastra-openapi` | `OpenAPIAdapter` | web | none | - | Discovers OpenAPI descriptions and checks documented protected GET endpoints |
| `ishastra-authz` | `AuthorizationDiffAdapter` | web, api | none | - | Compares responses across configured test principals for authorization differences |
| `ishastra-ssrf-oob` | `SSRFOOBAdapter` | web, api | none | - | Confirms blind SSRF with out-of-band canary callbacks |
| `ishastra-git-exposure` | `GitExposureAdapter` | web, api | none | - | Checks whether a `.git` directory is exposed |
| `ishastra-tcp` | `TCPPortAdapter` | web, api, network | none | - | Checks which authorized TCP ports are open |
| `nmap` | `NmapAdapter` | web, host | proxy | `nmap` | TCP connect discovery on authorized ports |
| `nuclei` | `NucleiAdapter` | web | proxy | `nuclei` | Template-based web checks with a fixed allowlist |
| `nikto` | `NiktoAdapter` | web | proxy | `nikto` | Bounded web server checks |
| `sqlmap` | `SqlmapAdapter` | web, api | proxy | `sqlmap` | Read-only SQL injection detection; requires high-risk authorization |

The `tcp-port-scanner` adapter is an out-of-process plugin. It uses
`enforcement = "proxy"` and appears in the `plugins` profile.

## Profiles

Profiles are defined in `PROFILES` in `src/ishastra/core/adapters.py`:

| Profile | Adapters |
| --- | --- |
| `web` | `ishastra-http`, `ishastra-git-exposure` |
| `web-crawl` | `ishastra-crawl`, `ishastra-http`, `ishastra-git-exposure` |
| `web-deep` | `ishastra-crawl`, `ishastra-http`, `ishastra-dynamic-validation`, `ishastra-git-exposure`, `nuclei`, `nikto` |
| `web-full` | `web-deep` plus `sqlmap` |
| `api` | `ishastra-http`, `ishastra-openapi`, `ishastra-git-exposure` |
| `api-deep` | `ishastra-crawl`, `ishastra-http`, `ishastra-openapi`, `ishastra-authz`, `ishastra-ssrf-oob`, `ishastra-dynamic-validation`, `ishastra-git-exposure`, `nuclei` |
| `api-full` | `api-deep` plus `nikto`, `sqlmap` |
| `ports` | `ishastra-tcp`, `nmap` |
| `network` | `ishastra-http`, `ishastra-tcp`, `nmap`, `ishastra-git-exposure` |
| `plugins` | Discovered plugin adapters, when present |

## Example

```bash
# Run an assessment with a signed scope document
ishastra assess run \
  --target https://app.example.com/ \
  --scope scope.json \
  --profile web \
  --output result.sarif
```

```python
from ishastra.core.adapters import ADAPTERS, select

adapter = ADAPTERS["ishastra-http"]
print(adapter.contract())
print([item.id for item in select("web")])
```

## Details

- **HTTP adapter:** sends requests with redirects disabled and connects only to the pinned destination IP. It records redirect locations as notes and does not treat redirects as vulnerabilities by themselves.
- **Crawler:** produces no findings on its own. It stores discovered in-scope URLs in `context["discovered_urls"]` for later adapters.
- **Authorization difference and SSRF adapters:** report unavailable when the required scope configuration (`auth.users` or `collab.host`/`collab.port`) is missing.
- **External tools:** see [External Tools](external.md) for proxy enforcement and installation requirements.
