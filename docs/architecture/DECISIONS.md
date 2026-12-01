# Architecture Decisions and Risk Register

This file is the single place that answers two questions for every layer:
**is it actually running**, and **what risk remains**. Documentation elsewhere
must not claim more than this table.

Status legend: **wired** = reachable from the API, worker, or CLI;
**library** = implemented and unit-tested but not called by the running
system; **experimental** = opt-in path with known gaps.

## Runtime integration status

| Layer | Code | Status | Called from |
|-------|------|--------|-------------|
| SQLite pragmas (WAL, `busy_timeout=10s`, FK, `synchronous=NORMAL`) | `core/store.py` `_connect` (~L1382) and `connect` (~L4384) | wired | every DB connection |
| API request body limit / JSON depth | `api/body_depth.py`, `api/app.py:336` | wired | all mutating HTTP routes |
| Worker queue bound and rejection | `core/worker.py:187` | wired | assessment submission |
| Worker RSS check (RSS via `resource.getrusage`, GC trigger) | `core/worker.py:_maybe_check_memory` | wired | after each job |
| Probe response body cap (64 KiB) and per-request deadline | `core/probe.py` (`MAX_BODY`) | wired | HTTP adapter |
| Redirects observed, scope-checked, **not followed** | `core/probe.py` (`redirect_to`, `redirect_in_scope`) | wired | HTTP adapter |
| Evidence bundle size ceiling (256 MiB) | `core/bundle.py` `MAX_BUNDLE_BYTES` | wired | `ishastra bundle`, tests |
| Disk-space preflight before evidence/bundle/report writes | `cli._require_disk_space` | wired | `ishastra bundle`, `ishastra evidence`, report writers |
| Job-scoped DNS resolution reuse + 5 s positive TTL | `scope.begin_resolution_cache`, `_ttl_lookup`, `jobs._execute` | wired | every assessment job and submission validation |
| Database row retention | `retention.py` + scheduler | wired | scheduler |

## ADR-001: One writer per SQLite database

**Context.** SQLite is the supported pilot backend and has no multi-node
coordination. Two processes writing the same database would corrupt the audit
chain's serialization assumptions.

**Decision.** Run one API/worker process per database file; enforce a worker
lease; on restart, mark rows left `queued`/`running` as failed rather than
replaying them. WAL plus a 10 s busy timeout keeps readers non-blocking.

**Consequence.** No HA, no rolling deploy without a maintenance window. Scaling
out means `ISHASTRA_QUEUE=redis-streams` with a shared database that supports
concurrent writers (PostgreSQL), both marked experimental.

## ADR-002: Redirects are evidence, not navigation

**Context.** Following a redirect from an in-scope host to an internal address
is a classic scope-gate bypass.

**Decision.** The probe performs a single request with redirects disabled. A
`3xx` is recorded as `redirect_to` with `redirect_in_scope` computed by the same
scope gate used for the original target, and is not classified as a
vulnerability on its own.

**Consequence.** Redirect-based open-redirect findings remain a manual review
item. No redirect chain is ever fetched, so there is no chain to validate.

## ADR-003: One assessment deadline, inline work off the event loop

**Context.** Per-adapter timeouts let a slow adapter multiply the wall clock by
the number of adapters, and a synchronous assessment inside an async handler
froze health checks and every other request.

**Decision.** `jobs._execute` computes a single `deadline` for the job and hands
each adapter only the remaining budget; adapters that never start are marked
`TIMEOUT`. Inline (`wait=true`) assessments run via `asyncio.to_thread`.

**Consequence.** The job's total duration is bounded by its configured timeout.
A single adapter can consume the whole budget by design; it cannot extend it.

## ADR-004: Evidence bundles are bounded in memory

**Context.** `build_bundle` assembled every member in a `BytesIO` and had no
size limit, so an unusually large job payload could exhaust the worker.

**Decision.** Members are measured before the zip buffer is allocated; above
`MAX_BUNDLE_BYTES` (256 MiB, or an explicit `max_bytes`) the call raises
`BundleError`. The off-box archival path for larger sets remains the raw
artifacts, not a bigger bundle.

**Consequence.** A bundle that would exceed the ceiling fails loudly at
creation instead of OOMing the worker; larger sets are archived as raw
artifacts rather than a bigger bundle.

## ADR-005: The unwired resource-management layer was removed

**Context.** Artifact lifecycle, storage quotas, resource profiles, database
optimization and streaming helpers were fully unit-tested but had no runtime
caller. Keeping them forced the documentation to describe behavior operators
could not rely on, and their tests kept dead code green.

**Decision.** Delete the unwired modules, their tests, and the benchmark that
exercised them (`scripts/resource_benchmark.py`,
`docs/benchmarks/resource-baseline.json`). Reintroduce a capability only
together with its caller, configuration and tests.

**Consequence.** The runtime relies on the limits that are actually enforced:
`MAX_BUNDLE_BYTES`, the API body limit, the worker queue bound, the RSS check,
and a free-space preflight on CLI evidence/bundle/report writes. There is no
per-tenant storage quota or artifact retention state machine; other disk-full
writes surface as ordinary I/O errors.

## ADR-006: Resolutions are reused within a job and briefly across submissions

**Context.** Scope validation runs once per asset and again per probe, so one
assessment resolved the same host many times. The per-host resolution budget
(64 burst, 64/s) was exhausted at ~20 assessments/s to one host, and jobs were
rejected with `resolution_failed` before scanning.

**Decision.** Two layers, both host-keyed (port does not change the address
set):

1. `_execute` opens a context-local cache for one job and closes it in a
   `finally` before the next job, so probes and assets in a scan share one
   lookup.
2. A process-wide cache holds **positive** answers for `RESOLVE_CACHE_TTL`
   (5 s), covering validation at submission time, which runs outside the job.

Every cached address is re-checked against the authorized networks when used,
and the job still pins its destination from a validated address, so a stale
answer cannot widen scope; at worst a scan connects to a previously authorized
IP for up to 5 s.

**Consequence.** Repeated probes and assets in one job cost one resolution, and
consecutive submissions to the same host cost roughly one per 5 s. Measured:
30 offered assessments/s completed 503/503 jobs (versus 111/373 failures at
20/s before), and a 120 s run completed 2232/2232 with zero failures. The
per-host budget now applies to distinct hosts and TTL misses rather than to
every probe.

## ADR-007: Evidence writes are atomic

**Context.** An interrupted or full-disk write to a zip/HTML/PDF evidence file
left a truncated artifact that looked like a real one.

**Decision.** `bundle`, `evidence` and PDF evidence writers write to a sibling
temporary file, `flush` + `fsync`, then `os.replace` onto the target. The disk
preflight runs first; any exception removes the temporary file.

**Consequence.** The target is either the old file or the complete new one.
fsync covers process and host crashes; it does not make the check-then-write
window on disk capacity atomic, so a disk that fills between preflight and
write still raises -- with the old file intact and no partial target. The
preflight adds `ISHASTRA_DISK_RESERVE_MB` (default 64) to the required space,
so a successful write leaves working headroom.

## Risk register

| Risk | Severity | Current mitigation | Residual / next step |
|------|----------|--------------------|----------------------|
| Database/Redis failover is external; no combined node-loss test | High | App tier is active-active (`values-ha.yaml`); Redis consumer groups / PostgreSQL `SKIP LOCKED` claims; scheduler leader election with fencing; warm-standby drill (`scripts/dr_drill.py`, CI `dr-drill`, 8.8–14.1 ms process RTO on SQLite) | Managed or Patroni/Sentinel-backed data services; multi-node chaos exercise |
| Disk exhaustion during evidence/DB growth | Medium | 256 MiB bundle ceiling; DB row retention; SQLite page reclaim via `vacuum` | Wire `check_disk_space_safe()` before bundle/artifact writes (ADR-005) |
| Memory guard portability | Low | Linux reads current RSS (`/proc/self/statm`); macOS/Windows fall back to peak | Add a platform API if live RSS is needed there |
| Per-host resolution budget caps scan throughput | Resolved (measured) | Job cache + 5 s positive TTL: 30/s completed 503/503; 120 s sustained run completed 2232/2232 with 0 failures | Re-measure above ~64 distinct hosts/s or if the TTL is disabled; the budget still protects cache misses |
| In-process queue loses waiting jobs on crash | Medium | Jobs re-marked failed on restart; `redis-streams` opt-in | Promote `redis-streams` after its CI job has a green history |
| `k8s-jobs` and PostgreSQL paths are experimental | Medium | Clearly labelled; single-host path tested | Soak and failure-injection before production claims |
| No third-party security audit | High (procurement) | Internal threat model, tests, TLA+ for scope gate | External audit/pentest (out of repo scope) |
| Package not yet on PyPI | Low | Wheel builds and smoke-tests in CI; release workflow ready | Cut a `v*` tag |
| Redirect/open-redirect analysis is manual | Low | Redirects never followed (ADR-002) | Optional manual checklist entry |
