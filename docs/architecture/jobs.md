# Assessment Execution & Persistence Lifecycle

Assessment jobs are processed synchronously within bounded profile time budgets (`PROFILE_TIME_BUDGETS` in `lib/adapters.js`) and persisted to PostgreSQL via Drizzle ORM (`src/db/store.ts`).

## Request Flow

1. Client calls `POST /api/assess` with `{ target, profile }`.
2. Auth middleware validates Firebase ID token or Bearer API key + optional MFA (`lib/mfa.js`).
3. Scope Gate (`lib/scope_gate.js`) validates `target` against `activeScope`. Denials return `403` and append `scope_gate_denied` to `audit_entries`.
4. `evaluateAdapterRuns(profile)` inspects adapter availability and marks unavailable external tools honestly (`partial: true`).
5. `synthesizeRawFindings()` builds normalized findings stored in `workspace_records` (`jobs` and `findings` collections) alongside an audited `assessment_completed` entry.
6. Clients retrieve full JSON (`GET /api/assess/:id`), SARIF 2.1.0 (`GET /api/assess/:id/sarif`), or CI pass/fail summary (`GET /api/assess/:id/ci-summary`).

## Persistence & Scaling Notes

- Designed for single-host PostgreSQL / Cloud SQL (`pg.Pool`, `SQL_POOL_MAX` default 20) with lazy startup hydration (`ensureDbHydrated()`).
- Leaves zero orphaned background queues when restarted; all completed records and audit chains survive restarts when `SQL_*` credentials are configured.
