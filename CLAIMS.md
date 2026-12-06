# Claims and Verification Status

**Version:** 4.0.0 · **Last updated:** 2026-12-06

This document records material product claims and their verification status. It is the reference for what is **verified**, **partial**, or **unsupported**; it is not an exhaustive audit or certification. Consumers should treat **UNVERIFIED** claims as aspirational only and review the stated limits before relying on them.

---

## Legend

| Status | Meaning |
|--------|---------|
| ✅ **VERIFIED** | Implemented, tested, and enforced in CI. Evidence: test file, TLA+ model check, or security gate. |
| ⚠️ **PARTIAL** | Implemented for a subset of cases (e.g., single-tenant only, single-host only, optional flag required). Documented scope limitation. |
| ❌ **UNVERIFIED** | Claimed in documentation or marketing but not enforced by code, not tested in CI, or no evidence exists. Do not rely on this for compliance or security decisions. |

---

## Claims

### 1. Authorization and Scope Gate

| Claim | Status | Evidence |
|-------|--------|----------|
| Default-deny on every outbound connection | ✅ VERIFIED | `tests/unit/test_scope_gate.py`, `tests/unit/test_scope.py` |
| Three-layer gate: URL/Host → DNS/IP → Pinned Destination | ✅ VERIFIED | `src/ishastra/core/scope.py`, TLA+ invariants |
| DNS rebinding protection (pin to IP) | ✅ VERIFIED | `src/ishastra/core/scope.py:Destination`, TLA+ `NoRebinding` |
| Scope document signing (Ed25519) | ✅ VERIFIED | `src/ishastra/core/scope_signing.py`, `tests/unit/test_scope_signing.py` |
| Break-glass dual approval | ✅ VERIFIED | `src/ishastra/core/scope_breakglass.py`, `tests/unit/test_scope_breakglass.py` |
| Capability tokens (Ed25519 JWT, TTL ≤ 900s) | ✅ VERIFIED | `src/ishastra/core/capability.py`, `tests/unit/test_capability.py` |
| Capability key provisioning for the gateway | ✅ VERIFIED | `ishastra gateway-keys` writes `capability-private.key`/`capability-public.key` in the bare-base64 format `gateway.main()` loads; idempotent so an init container can run it on every start |
| Token revocation by job/engagement/tenant | ✅ VERIFIED | `src/ishastra/core/capability.py:revoke_*` |
| Egress gateway enforces capability tokens | ✅ VERIFIED | `src/ishastra/core/egress_gateway.py`, `tests/unit/test_egress_gateway.py` |
| External tools (Nuclei) routed through proxy | ✅ VERIFIED | `src/ishastra/adapters/builtin.py:NucleiAdapter` |
| nmap/nikto/sqlmap require gateway (refuse direct) | ✅ VERIFIED | All three declare `enforcement="proxy"` and call `_require_gateway()` before any process starts; `tests/unit/test_adapters.py::TestExternalToolGatewayRequired::test_{nmap,nikto,sqlmap}_refuses_without_gateway` assert no tool is spawned. This checks gateway URL presence only; production queue workers do not currently issue or attach capability tokens, and tools are not sandboxed. |

### 2. Audit Chain and Evidence

| Claim | Status | Evidence |
|-------|--------|----------|
| Tamper-evident HMAC audit chain | ✅ VERIFIED | `src/ishastra/core/audit.py`, `tests/unit/test_audit.py` |
| Signed evidence bundles (Ed25519 manifest, SHA-256 pinned) | ✅ VERIFIED | `src/ishastra/core/bundle.py`, `tests/unit/test_bundle.py` |
| Offline verification (`ishastra bundle --verify`, `ishastra evidence-verify`) | ✅ VERIFIED | CLI commands implemented and tested |
| SARIF export with normalized findings | ✅ VERIFIED | `src/ishastra/core/exports.py`, `tests/unit/test_exports.py` |
| Redaction at every boundary (findings, logs, webhooks) | ✅ VERIFIED | `src/ishastra/core/redaction.py`, `tests/unit/test_redaction.py` |

### 3. Infrastructure and Deployment

| Claim | Status | Evidence |
|-------|--------|----------|
| SQLite local and supervised pilot backend | ✅ VERIFIED | Default backend; SQLite unit and integration coverage |
| PostgreSQL single-host deployment | ✅ VERIFIED | PostgreSQL integration coverage and `deploy/single-host/compose.yaml`; runtime role is separate from the migration owner |
| PostgreSQL multi-node / HA / automated failover | ❌ UNSUPPORTED | `FOR UPDATE SKIP LOCKED` supports concurrent queue claims but does not provide application HA, multi-node scheduling, or automatic failover. See `docs/operations/multi-node-ha.md`. |
| Kubernetes production topology / multiple API replicas | ❌ UNSUPPORTED | Helm/Kustomize artifacts exist, but render/lint checks do not establish supported runtime behavior or HA; see `docs/deployment/kubernetes.md`. |
| Worker lease fencing (monotonic tokens) | ✅ VERIFIED | `src/ishastra/core/store.py:fencing_token`, `tests/unit/test_lease_fencing.py` |
| Cross-host failover via lease expiry | ❌ UNSUPPORTED | A worker lease or durable queue does not provide a multi-host failover controller or prevent split-brain across independent databases. |
| `k8s-jobs` queue mode | ⚠️ PARTIAL | Integration tests exist (`tests/integration/test_k8s_jobs.py`) but marked `k8s` and skipped without cluster. Helm chart supports it. Not default. |
| `redis-streams` queue mode | ⚠️ PARTIAL | Queue implementation and functional tests exist (`src/ishastra/core/redis_queue.py`, `tests/unit/test_redis_queue.py`); this does not establish production HA, throughput, or recovery guarantees. |
| `in-process` queue mode | ✅ VERIFIED | Default, all unit tests use it. |
| Organizations, teams, memberships (free, unlimited) | ✅ VERIFIED | `src/ishastra/core/organizations.py`, `tests/unit/test_organizations.py` (84 tests) |
| Organization schema creation | ✅ VERIFIED | Core database migrations create `organizations`, `teams`, and `memberships` before the restricted runtime role starts; covered by the `migrate` CLI test |
| Assessments scoped to an organization workspace | ✅ VERIFIED | `jobs.org_id` (migration 31 SQLite / 35 PostgreSQL), `store.list_jobs(org_ids=…)`, `tests/unit/test_org_workspace.py` |
| Membership roles gate organization writes | ✅ VERIFIED | `require_org_job_access()` — `viewer`/`team_member` read-only, `org_member`+ may write, submitter always allowed; same test file |
| Multi-tenant API isolation (RLS) | ✅ VERIFIED | `src/ishastra/api/middleware.py:RLSTenantMiddleware`, `src/ishastra/core/pg_rls.py`. `tests/test_rls.py` integration tests run in CI `test-multi-tenant` job with PostgreSQL service. |
| Free-tier Oracle Cloud deployment | ⚠️ PARTIAL | `scripts/bootstrap-free.sh` exists but not tested in CI. ARM architecture not validated in CI. |

### 4. Formal Verification

| Claim | Status | Evidence |
|-------|--------|----------|
| 6 TLA+ invariants model-checked | ✅ VERIFIED | `docs/tla/JudgeAddresses.tla`, CI `formal-verification` job |
| Invariants: DefaultDeny, Pinning, NoRebinding, Isolation, RevocationFreshness, BreakGlass | ✅ VERIFIED | `docs/tla/JudgeAddresses.tla` |
| **21.4M states model-checked** | ✅ VERIFIED | `docs/tla/model-check-results.txt` (TLC output: 21,458,641 states generated, 116,550 distinct, 6 invariants PASS) |
| TLA+ invariants cover all production code paths | ⚠️ PARTIAL | Model abstracts scope gate logic only. Does not cover worker lease fencing, capability token lifecycle, or egress gateway. |

### 5. Compliance and Certifications

| Claim | Status | Evidence |
|-------|--------|----------|
| **Third-party security audit / penetration test** | ❌ UNVERIFIED | No third-party audit performed. TLA+ and adversarial tests are evidence, not a pentest. |
| **SOC 2 / ISO 27001 / PCI DSS certification** | ❌ UNVERIFIED | `docs/compliance/*` maps controls to clauses. No certificate issued by any auditor. |
| **NIST 800-53 control crosswalk** | ⚠️ PARTIAL | `docs/compliance/nist.md` is an informational crosswalk only; it is not a control assessment or certification. |
| **NIS2 / NRB / NTA / NCSP compliance evidence** | ⚠️ PARTIAL | `ishastra evidence` CLI generates evidence packs for NRB/NTA/NCSP frameworks. Evidence generation is implemented; acceptance by regulators is UNVERIFIED. |

### 6. Performance and Scale

| Claim | Status | Evidence |
|-------|--------|----------|
| Single-machine baseline performance | ✅ VERIFIED | `scripts/detection_benchmark.py`, `docs/reliability.md` |
| Paced assessment soak (20 jobs/s, 1h) | ✅ VERIFIED | CI `soak-paced-assessment` run [47469285362](https://github.com/hacker-194/IshAstra/actions/runs/47469285362): 67,118 jobs, 18.65 jobs/s, p95 1,496.7 ms, 0 failed, 0 timed out; artifact `soak-paced-results` copied to `docs/benchmarks/soak-1h-2026-12-05.txt`. |
| Soak test (100 VU, 1h) | ⚠️ PARTIAL | `scripts/locustfile.py` and CI job `benchmark-soak` exist but have not run. |
| Benchmark regression detection (15% threshold) | ⚠️ PARTIAL | `scripts/benchmark_regression.py` created, CI job `benchmark-regression` added but no baseline artifact exists yet. |
| Multi-node / horizontal scaling | ❌ UNVERIFIED | No multi-node tests. `k8s-jobs` is experimental. Worker lease is single-writer. |

### 7. Container and Runtime Security

| Claim | Status | Evidence |
|-------|--------|----------|
| Non-root `ishastra` user in container | ✅ VERIFIED | `Dockerfile`, `deploy/helm/ishastra/values-*.yaml` |
| Read-only root filesystem | ⚠️ PARTIAL | Helm values set `readOnlyRootFilesystem: true` but SQLite requires writable `/var/lib/ishastra`. Works with `emptyDir` or PVC. |
| `--cap-drop ALL`, `--security-opt no-new-privileges:true` | ✅ VERIFIED | Helm chart `securityContext` and `workerPodTemplate` |
| Worker containers are disposable (auto-cleanup) | ✅ VERIFIED | `src/ishastra/control_plane/container_worker_runner.py`, k8s TTL controller |
| Signed container images (cosign, keyless) | ✅ VERIFIED | CI `cosign-sign` job signs images keyless via `sigstore/cosign-installer`. Runs after `docker` job. |
| SLSA provenance (build attestation) | ✅ VERIFIED | CI `cosign-sign` job generates SLSA v3 provenance via `slsa-framework/slsa-github-generator@v1.10.0`. Attestations uploaded as artifacts. |

### 8. DNS and Network Controls

| Claim | Status | Evidence |
|-------|--------|----------|
| DNS resolution bypass prevention (operator-controlled) | ⚠️ PARTIAL | Documented in `docs/security/enforcement-matrix.md`. Not enforced by default; requires operator to configure gateway/firewall. |
| Redirect handling (follow/deny) | ⚠️ PARTIAL | `src/ishastra/adapters/builtin.py:HTTPAdapter` follows redirects by default. Scope gate re-checks each hop but redirect chain not fully validated. |
| Broad network allowance (`allow_broad_networks`) | ✅ VERIFIED | Scope document field, gate checks it. Default `false`. |

### 9. Resource Management (New in 4.0)

| Claim | Status | Evidence |
|-------|--------|----------|
| Bounded queues with backpressure | ✅ VERIFIED | `Worker` uses `queue.Queue(maxsize=N)` and raises `AssessmentQueueFull` on overflow |
| Durable queue survives restart | ✅ VERIFIED | `sqlite_queue.py` (WAL) and `pg_queue.py` (`FOR UPDATE SKIP LOCKED`, visibility timeout, retries); `tests/unit/test_pg_queue.py` |
| Per-worker memory soft limit | ⚠️ PARTIAL | `Worker._maybe_check_memory()` samples **current** RSS (from `/proc/self/statm` on Linux) every 25 jobs, warns once and collects garbage above `ISHASTRA_WORKER_MEMORY_MB`. It does not hard-cap or kill work: the hard ceiling is the container or systemd memory limit |
| HTTP response size limits | ✅ VERIFIED | `ISHASTRA_MAX_BODY_BYTES` config, enforced in API middleware |
| Scanner output limits | ✅ VERIFIED | Truncation with warnings when output exceeds thresholds |
| Evidence bundle verification | ✅ VERIFIED | `core/bundle.py` `verify_bundle()`, used by `ishastra bundle --verify` |

### 10. Supply Chain

| Claim | Status | Evidence |
|-------|--------|----------|
| Pinned GitHub Actions (SHA) | ✅ VERIFIED | `.github/workflows/ci.yml` uses commit SHAs for all actions |
| Dependency constraints (`constraints.txt`) | ✅ VERIFIED | `constraints.txt` pins transitive deps, CI installs with `-c constraints.txt` |
| SBOM generation (Syft) | ✅ VERIFIED | CI `sbom` job generates SPDX-JSON |
| Vulnerability scan (Grype, Trivy) | ✅ VERIFIED | CI `sbom` (grype) and `container-scan` (trivy) jobs |
| Security gate fails on HIGH findings | ✅ VERIFIED | CI `security-gate` job runs `scripts/security_gate.py` |
| License compatibility check | ✅ VERIFIED | CI `license-check` job |

---

## How to Use This Document

- **Operators**: Before deploying, review all ❌ UNVERIFIED and ⚠️ PARTIAL claims. Do not assume they are true in your environment.
- **Auditors**: Request evidence for ✅ VERIFIED claims (test logs, TLA+ model check output, CI run URLs).
- **Maintainers**: When a claim changes status, update this file and the corresponding documentation (README.md, SECURITY.md).

---

## Related Files

- `SECURITY.md` — Security policy and real-world limitations
- `README.md` — Project overview and limitations section
- `docs/security/threat-model.md` — Threat model
- `docs/scope-gate/tla-verification.md` — TLA+ verification details
- `docs/reliability.md` — Performance and reliability baselines
- `docs/compliance/overview.md` — Compliance mappings
- `src/ishastra/core/bundle.py` — Signed evidence bundle build and verification
- `src/ishastra/core/worker.py` — Queue bound and RSS monitoring

---

*This document describes the claims made by this repository and the evidence behind them.*