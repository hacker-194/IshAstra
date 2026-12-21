# Custom Adapters

IshAstra registers assessment adapters and profile mappings in `lib/adapters.js`. Customizing profiles or adding domain-specific baseline checks follows a single Node.js ESM module contract with unit tests in `tests/adapters.test.js`.

## Module Structure (`lib/adapters.js`)

- `ADAPTER_LIST`: Ordered catalog of supported built-in and external binary adapters (`id`, `name`, `external`, `requires_binary`).
- `PROFILES`: Named assessment profiles mapping profile IDs (`quick-evidence`, `web`, `api`, `api-deep`, `mobile`, `cloud-config`, etc.) to adapter ID arrays.
- `PROFILE_TIME_BUDGETS`: Explicit execution budget in seconds per profile.
- `evaluateAdapterRuns(profile, opts)`: Verifies binary availability and returns `{ adapters, unavailable, partial }`.
- `synthesizeRawFindings(target, profile, headers)`: Generates normalized structured findings for the baseline pass.

## Adding a Baseline Check or Profile

1. Add your adapter metadata object to `ADAPTER_LIST` in `lib/adapters.js` (declare `requires_binary` honestly if an external executable is needed).
2. Reference the adapter ID inside `PROFILES` and define its execution budget in `PROFILE_TIME_BUDGETS`.
3. Add deterministic finding synthesis rules in `synthesizeRawFindings()` with `severity`, `confidence`, `cwe`, `location`, and `remediation`.
4. Add unit assertions in `tests/adapters.test.js` and verify `npm test` passes.

## Security Rules

- Never execute shell strings via `exec` or concatenate unsanitized target strings into command arguments.
- Always enforce `checkScopeGate()` before dispatching any target check (`server.js` runs Scope Gate prior to creating jobs or running probes).
- Never mark an adapter `completed` if its underlying check did not execute — return `unavailable` and `partial: true`.

See [Adapter SDK Reference](sdk.md) for exported signatures.
