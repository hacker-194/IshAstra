# Adapter SDK Reference (`lib/adapters.js`)

`lib/adapters.js` provides pure, dependency-free functions used by `server.js` and tested in `tests/adapters.test.js`.

## Exported Constants

- `ADAPTER_LIST`: Array of `{ id, name, external, requires_binary? }`.
- `PROFILES`: Map of profile name → array of adapter IDs.
- `PROFILE_TIME_BUDGETS`: Map of profile name → timeout budget in seconds.
- `SLA_DAYS`: Map of finding severity (`critical`, `high`, `medium`, `low`, `info`) → remediation SLA days.

## Exported Functions

### `evaluateAdapterRuns(profile, options?)`

Checks every adapter in `PROFILES[profile]`. When an adapter declares `requires_binary`, checks either `options.availableBins` (Set of executable names) or inspects `PATH` safely without spawning arbitrary commands.

Returns:
```js
{
  adapters: [{ id, status: 'completed' | 'unavailable', reason? }],
  unavailable: ['nmap', ...],
  partial: boolean
}
```

### `synthesizeRawFindings(target, profile, headers?)`

Produces normalized raw findings based on target scheme, security headers, and profile context.

### `buildSarifReport(job)`

Converts an assessment job record into a **SARIF 2.1.0** report object suitable for GitHub Code Scanning upload or offline archival.

### `buildCiSummary(job, failOn?)`

Evaluates job findings against a CI severity threshold (`critical` | `high` | `medium` | `low` | `info`) and returns `{ passed, fail_on, counts, blocking_findings }`.
