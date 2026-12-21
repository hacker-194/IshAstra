# Adapter Architecture

Assessment adapters, profiles, SARIF 2.1.0 report builders, and CI severity gate evaluators live in `lib/adapters.js`.

## Flow

1. `POST /api/assess` resolves the requested profile (`quick-evidence`, `web`, `web-deep`, `api`, `api-deep`, `mobile`, `cloud-config`, etc.) after `checkScopeGate()` succeeds.
2. `evaluateAdapterRuns(profile)` checks whether each adapter's binary dependency (when external) is present in `PATH`.
3. Built-in in-process adapters run sandbox-safe baseline and header/config checks (`synthesizeRawFindings()`). Unavailable external binaries (`nmap`, `nuclei`, `nikto`, `sqlmap`) are marked `status: 'unavailable'` with `partial: true` rather than being reported clean.
4. `buildSarifReport()` and `buildCiSummary()` transform findings into SARIF 2.1.0 and CI pass/fail summaries.

## Testing

Covered directly by `tests/adapters.test.js` and `tests/api_integration.test.js` (`npm test`). See [Built-in Adapters](../adapters/built-in.md).
