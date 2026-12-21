# Built-in Adapters & Profiles

Assessment adapters, profiles, coverage evaluation, SARIF 2.1.0 formatting, and CI gate summaries are implemented in `lib/adapters.js` and tested in `tests/adapters.test.js`.

## Built-in Adapters (`ADAPTER_LIST`)

| ID | Enforcement | External Binary | Purpose |
|---|---|---|---|
| `ishastra-http` | `in-process` | None | Baseline HTTP/HTTPS transport, response headers, and TLS surface checks |
| `ishastra-git-exposure` | `in-process` | None | Sensitive `.git` and config exposure heuristics |
| `ishastra-crawl` | `in-process` | None | Bounded same-origin route inventory hints |
| `ishastra-openapi` | `in-process` | None | API endpoint & Swagger/OpenAPI exposure checks |
| `ishastra-authz` | `in-process` | None | Role/authorization configuration checks |
| `ishastra-ssrf-oob` | `in-process` | None | SSRF control & outbound boundary checks |
| `ishastra-dynamic-validation` | `in-process` | None | Safe baseline validation checks |
| `ishastra-tcp` | `in-process` | None | Authorized port hygiene & manifest validation |
| `nmap` | `external-binary` | `nmap` | Optional host port enumeration when `nmap` binary is installed |
| `nuclei` | `external-binary` | `nuclei` | Optional template checks when `nuclei` binary is installed |
| `nikto` | `external-binary` | `nikto` | Optional web server scan when `nikto` binary is installed |
| `sqlmap` | `external-binary` | `sqlmap` | Optional read-only SQLi verification when `sqlmap` binary is installed |

## Honest Unavailable Reporting

When external binaries (`nmap`, `nuclei`, `nikto`, `sqlmap`) are not installed in the container, `evaluateAdapterRuns()` marks them `status: 'unavailable'` and sets `partial: true` on the assessment job. IshAstra never reports skipped external tools as clean scans.

## Assessment Profiles (`PROFILES`)

| Profile | Budget (s) | Adapters |
|---|---|---|
| `quick-evidence` | 30 | `ishastra-http`, `ishastra-git-exposure` |
| `web` | 60 | `ishastra-http`, `ishastra-git-exposure` |
| `web-crawl` | 90 | `ishastra-crawl`, `ishastra-http`, `ishastra-git-exposure` |
| `web-deep` | 180 | `ishastra-crawl`, `ishastra-http`, `ishastra-dynamic-validation`, `ishastra-git-exposure`, `nuclei`, `nikto` |
| `api` | 90 | `ishastra-http`, `ishastra-openapi`, `ishastra-git-exposure` |
| `api-deep` | 240 | `ishastra-crawl`, `ishastra-http`, `ishastra-openapi`, `ishastra-authz`, `ishastra-ssrf-oob`, `ishastra-dynamic-validation`, `ishastra-git-exposure`, `nuclei` |
| `network` | 120 | `ishastra-http`, `ishastra-tcp`, `nmap`, `ishastra-git-exposure` |
| `ports` | 90 | `ishastra-tcp`, `nmap` |
| `mobile` | 120 | `ishastra-http`, `ishastra-openapi`, `ishastra-authz` |
| `cloud-config` | 120 | `ishastra-http`, `ishastra-dynamic-validation` |

## Example Usage (API & Node.js)

```bash
curl -fsS -X POST http://127.0.0.1:3000/api/assess \
  -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  -H "Content-Type: application/json" \
  -d @examples/profiles/quick-evidence.json
```

```js
import { PROFILES, evaluateAdapterRuns, buildSarifReport } from './lib/adapters.js';

const run = evaluateAdapterRuns('web-deep');
console.log(run.partial, run.adapters);
```
