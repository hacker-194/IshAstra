# Claims and Verification Status

**Version:** 4.0.2 · **Last updated:** 2026-12-20

This document records material product claims and their verification status. It is the reference for what is **verified**, **partial**, or **unsupported**; it is not an exhaustive audit or certification. Consumers should treat **UNVERIFIED** claims as aspirational only and review the stated limits before relying on them.

---

## Legend

| Status | Meaning |
|--------|---------|
| **VERIFIED** | Implemented, tested, and enforced in CI. Evidence: test file, TLA+ model check, or security gate. |
| **PARTIAL** | Implemented for a subset of cases (e.g., single-tenant only, optional flag required). Documented scope limitation. |
| **UNVERIFIED** | Claimed in documentation or marketing but not enforced by code, not tested in CI, or no evidence exists. Do not rely on this for compliance or security decisions. |
| **NOT SUPPORTED** | Explicitly not provided in this release; listed so operators do not infer support. |

**Truth-audit note (2026-12-19):** `VERIFIED` means code plus a test or CI check exists in this repository. It does not mean independent audit, regulator acceptance or production proof.

---

## Claims

### 1. Authorization and Scope Gate

| Claim | Status | Evidence |
|-------|--------|----------|
| Default-deny on every assessment target connection from built-in adapters | PARTIAL | `tests/unit/test_scope_gate.py`, `tests/unit/test_scope.py`, `tests/unit/test_adapters.py`. Platform outbound paths (ownership verification HTTP, webhooks, OIDC/SAML) and enabled plugins are not all routed through the Scope Gate; see `docs/security/threat-model.md`. |
| Three-layer gate: URL/Host → DNS/IP → Pinned Destination | VERIFIED | `src/ishastra/core/scope.py`, `tests/unit/test_scope_gate.py`, TLA+ address-policy invariants |
| DNS rebinding protection (pin to IP) for adapter HTTP traffic | PARTIAL | `src/ishastra/core/scope.py:Destination`, TLA+ `NoRebinding`, `tests/security/test_scope_gate_adversarial.py`. Ownership HTTP challenge verification (`core/ownership.py`) resolves to a public IP and connects to that pinned IP with Host/SNI preserved (`tests/unit/test_ownership.py`). Platform webhooks and OIDC/SAML identity-provider HTTP are not routed through the Scope Gate pinning path. |
| Scope document signing (Ed25519) | VERIFIED | `src/ishastra/core/scope_signing.py`, `tests/unit/test_scope_signing.py` |
| Break-glass dual approval | VERIFIED | `src/ishastra/core/scope_breakglass.py`, `tests/unit/test_scope_breakglass.py` |
| Capability tokens (Ed25519 JWT, TTL ≤ 900s) | VERIFIED | `src/ishastra/security/capabilities/token.py`, `tests/unit/test_capability_token.py` |
| Capability key provisioning for the gateway | VERIFIED | `ishastra gateway-keys` writes `capability-private.key`/`capability-public.key` in the bare-base64 format `gateway.main()` loads; idempotent so an init container can run it on every start |
| Token revocation by job/engagement/tenant | VERIFIED | `src/ishastra/security/capabilities/revocation.py` |
| Egress gateway enforces capability tokens | VERIFIED | `src/ishastra/security/egress/gateway.py`, `tests/unit/test_egress_gateway.py` |
| External tools routed through proxy | VERIFIED | `src/ishastra/core/adapters.py` (NucleiAdapter, NmapAdapter, NiktoAdapter, SqlmapAdapter); gateway tests in `tests/unit/test_adapters.py` |
| nmap/nikto/sqlmap require gateway (refuse direct) | VERIFIED | All three declare `enforcement="proxy"` and call `_require_gateway()` before any process starts; `tests/unit/test_adapters.py::TestExternalToolGatewayRequired::test_{nmap,nikto,sqlmap}_refuses_without_gateway` assert no tool is spawned. Queue workers issue short-lived, job-bound capability tokens (`src/ishastra/core/jobs.py:_issue_gateway_capability`) and hand them to the tools via `HTTP(S)_PROXY`; the tools themselves are not sandboxed. |

### 2. Audit Chain and Evidence

| Claim | Status | Evidence |
|-------|--------|----------|
| Tamper-evident HMAC audit chain | VERIFIED | `src/ishastra/audit.py`, `tests/unit/test_audit.py` |
| Signed evidence bundles (Ed25519 manifest, SHA-256 pinned) | VERIFIED | `src/ishastra/core/bundle.py`, `tests/unit/test_bundle.py` |
| Offline verification (`ishastra bundle --verify`, `ishastra evidence-verify`) | VERIFIED | CLI commands work without a network; they require the IshAstra CLI/Python install. |
| No-install standalone evidence verifier | VERIFIED | `scripts/verify_evidence_standalone.py` uses only the Python standard library; `tests/unit/test_standalone_evidence_verifier.py` covers valid, tampered, out-of-scope and wrong-key bundles with no network. It verifies the manifest signature, member hashes/order, optional inline scope signature and offline host/port scope checks. It does not perform DNS resolution or prove scanner behaviour. |
| SARIF export with normalized findings | VERIFIED | `src/ishastra/core/exports.py`, `tests/unit/test_export.py` |
| Redaction of credential-shaped values in findings, reports, webhooks, logs and recorded tool arguments | PARTIAL | `src/ishastra/core/redaction.py`, `tests/security/test_redaction_fuzzing.py`, `tests/unit/test_hardening_controls.py`. Best-effort pattern redaction; it cannot catch every possible secret format. |

### 3. Infrastructure and Deployment

| Claim | Status | Evidence |
|-------|--------|----------|
| SQLite local and supervised pilot backend | VERIFIED | Default backend; SQLite unit and integration coverage |
| PostgreSQL single-host deployment | VERIFIED | PostgreSQL integration coverage and `deploy/single-host/compose.yaml`; runtime role is separate from the migration owner |
| PostgreSQL HA / automated failover profile | PARTIAL | Experimental single-host Docker profile in `deploy/ha/postgres-patroni/` (3 etcd, 3 Patroni/PostgreSQL, HAProxy). Automated failover test on 2026-12-20 passed: 3-member cluster elected a leader, leader kill promoted a new leader, one queued job was reclaimed and completed once with attempts `[orphaned, completed]` and one row. Helm `values-ha-data.yaml` points the app at an external HA write endpoint; it does not deploy etcd/Patroni. Not a production-certified, cross-host or measured RTO/RPO topology. The single-host Compose deployment remains the default baseline. See `docs/runbooks/failover.md` and `docs/operations/multi-node-ha.md`. |
| Air-gapped install bundle | PARTIAL | `scripts/build_airgap_bundle.py` builds a tarball with four images, offline Compose (`pull_policy: never`), SPDX SBOM, internal `SHA256SUMS`, sidecar checksum and optional Ed25519 signature plus in-toto provenance. Local rebuild on 2026-12-20 used `ishastra:4.0.2` built from the tree: tarball and sidecar signature verified, unpacked `SHA256SUMS` verified, Compose rendered 7 `pull_policy: never` services, and `docker run --network none ... --version` returned `ishastra 4.0.2`. The bundle includes `.env.example` and PostgreSQL initdb scripts. The unpacked stack was also started offline with `--pull never`, a temporary `.env` and a signed scope: `migrate` exited 0 (schema 36), services were healthy, `/api/health` reported version 4.0.2 and `/api/ready` reported ready with database, audit chain and scope configured. Release workflow builds the bundle, but no tagged release has yet published one; SBOM covers app venv packages and image digests, not every OS package, and local provenance is not a certified SLSA level. See `docs/runbooks/airgap-install.md`. |
| Kubernetes app-tier replicas (API/scheduler/worker) | PARTIAL | `deploy/helm/ishastra/values-ha.yaml` sets 3 API (HPA 3-12), 2 scheduler (leader election), and 3 worker (HPA 3-30) replicas with PDBs and topology spread; `helm template` renders it. Leader election and leases are unit-tested, and `tests/integration/test_failover.py` verifies scheduler standby takeover and killed-worker job reclaim against PostgreSQL in CI. Data-tier failover and a live Kubernetes cluster failover test are not provided; see `docs/operations/multi-node-ha.md`. |
| Worker lease fencing (monotonic tokens) | VERIFIED | `src/ishastra/core/store.py:fencing_token`, `tests/unit/test_lease_fencing.py` |
| Cross-host failover without a replicated database | NOT SUPPORTED | A worker lease or durable queue does not provide a failover controller or prevent split-brain across independent databases. The Patroni profile is tested on one Docker host only. |
| `k8s-jobs` queue mode | PARTIAL | Integration tests exist (`tests/integration/test_k8s_jobs.py`) but marked `k8s` and skipped without cluster. Helm chart supports it. Not default. |
| `redis-streams` queue mode | PARTIAL | Queue implementation and functional tests exist (`src/ishastra/core/redis_queue.py`, `tests/unit/test_redis_queue.py`); this does not establish production HA, throughput, or recovery guarantees. |
| `inprocess` queue mode | VERIFIED | Default, all unit tests use it. |
| Organizations, teams, memberships (free, unlimited) | VERIFIED | `src/ishastra/core/organizations.py`, `tests/unit/test_organizations.py` (84 tests) |
| Organization schema creation | VERIFIED | Core database migrations create `organizations`, `teams`, and `memberships` before the restricted runtime role starts; covered by the `migrate` CLI test |
| Assessments scoped to an organization workspace | VERIFIED | `jobs.org_id` (migration 31 SQLite / 35 PostgreSQL), `store.list_jobs(org_ids=…)`, `tests/unit/test_org_workspace.py` |
| Membership roles gate organization writes | VERIFIED | `require_org_job_access()` — `viewer`/`team_member` read-only, `org_member`+ may write, submitter always allowed; same test file |
| Multi-tenant API isolation (RLS) | VERIFIED | `src/ishastra/api/middleware/rls.py:RLSTenantMiddleware`, `src/ishastra/core/pg_rls.py`. `tests/test_rls.py` integration tests run in CI `test-multi-tenant` job with PostgreSQL service. |
| Free-tier Oracle Cloud deployment | PARTIAL | `scripts/bootstrap-free.sh` exists but not tested in CI. ARM architecture not validated in CI. |

### 4. Formal Verification

| Claim | Status | Evidence |
|-------|--------|----------|
| 6 TLA+ invariants model-checked | VERIFIED | `docs/tla/JudgeAddresses.tla`, CI `formal-verification` job |
| Invariants: DefaultDeny, Pinning, NoRebinding, Isolation, RevocationFreshness, BreakGlass | VERIFIED | `docs/tla/JudgeAddresses.tla` |
| **21,458,641 states generated in TLC for the address-policy model** | VERIFIED | `docs/tla/model-check-results.txt` (TLC output: 21,458,641 states generated, 116,550 distinct, 6 invariants PASS). This is a bounded model of scope-gate address logic, **not** production verification. |
| Worker lease/capability/egress bounded model | VERIFIED (safety) | `docs/tla/LeaseFencing.tla` / `LeaseFencing.cfg`; `docs/tla/worker-egress-model-check-results.txt`: 3,803,303 states generated, 325,619 distinct, depth 12, no errors (2026-12-20). Checks `GatewayOnlyCurrentLease`, `CompletionOnlyCurrentLease`, `NoDuplicateCompletion`, `TokenEpochNotAhead`, `DoneImpliesCompletion` and `TypeOK` over a finite model. Safety only; liveness, clocks, etcd/Patroni consensus, SQL and network partitions are excluded. |
| TLA+ model coverage | PARTIAL | Two bounded models cover scope-gate address policy (include/exclude, networks, ports, ASN/country, expiry/revocation, special-use/IPv6-embedded addresses, destination pinning) and worker lease fencing, capability-token fields and the egress gateway accept check. Neither covers liveness/fairness, real clocks, etcd/Patroni consensus, PostgreSQL SQL, network partitions, token signing keys, revocation lists, redirects, adapters or API access control. |

### 5. Compliance and Certifications

| Claim | Status | Evidence |
|-------|--------|----------|
| **Third-party security audit / penetration test** | UNVERIFIED | No third-party audit performed. TLA+ and adversarial tests are evidence, not a pentest. |
| **SOC 2 / ISO 27001 / PCI DSS certification** | UNVERIFIED | `docs/compliance/*` maps controls to clauses. No certificate issued by any auditor. |
| **NIST 800-53 control crosswalk** | PARTIAL | `docs/compliance/nist.md` is an informational crosswalk only; it is not a control assessment or certification. |
| **NIS2 / NRB / NTA / NCSP compliance evidence** | PARTIAL | `ishastra evidence` CLI generates framework-labelled evidence packs (`src/ishastra/core/evidence.py`). Control IDs and mappings are internal labels, not verified against primary NRB/NTA/NCSP texts; regulator acceptance is UNVERIFIED. |
| Nepal regulatory testing cadence | VERIFIED (source) | Primary sources checked 2026-12-19: NRB Cyber Resilience Guidelines 2023 §§145–147, 156 require vulnerability scanning/assessment on a regular basis and penetration tests regularly and after major system updates/deployment; they do not state a quarterly rule. NTA Cyber Security Byelaw 2077 (2020) clauses 54–55 require penetration testing and vulnerability assessment every three months and an annual IS audit. NCSP mapping is UNVERIFIED. |

### 6. Performance and Scale

| Claim | Status | Evidence |
|-------|--------|----------|
| Single-machine baseline performance | VERIFIED | `scripts/benchmark_scope_gate.py`, `scripts/load_check.py`, `scripts/assessment_load_check.py`, `docs/reliability.md` |
| Paced assessment soak (20 jobs/s, 1h) | VERIFIED | CI `soak-paced-assessment` run [47469285362](https://github.com/hacker-194/IshAstra/actions/runs/47469285362): 67,118 jobs, 18.65 jobs/s, p95 1,496.7 ms, 0 failed, 0 timed out; artifact `soak-paced-results` copied to `docs/benchmarks/soak-1h-2026-12-05.txt`. |
| Soak test (100 VU, 1h) | PARTIAL | `scripts/locustfile.py` and CI job `benchmark-soak` run 100 VUs for 1 hour on `main` and tags. The harness was fixed on 2026-12-18 and a 15-second 20-user local run passed with 0 failures. No published capacity result for that 1-hour CI run yet. |
| Benchmark regression detection (15% threshold) | PARTIAL | `scripts/benchmark_regression.py` created, CI job `benchmark-regression` added but no baseline artifact exists yet. |
| Multi-node / horizontal scaling | UNVERIFIED | No multi-node performance result. The Patroni HA profile runs on one Docker host and has no cross-host benchmark. `k8s-jobs` is experimental. |

### 7. Container and Runtime Security

| Claim | Status | Evidence |
|-------|--------|----------|
| Non-root `ishastra` user in container | VERIFIED | `Dockerfile`, `deploy/helm/ishastra/values-*.yaml` |
| Read-only root filesystem | PARTIAL | Helm values set `readOnlyRootFilesystem: true` but SQLite requires writable `/var/lib/ishastra`. Works with `emptyDir` or PVC. |
| `--cap-drop ALL`, `--security-opt no-new-privileges:true` | VERIFIED | Helm chart `securityContext` and `workerPodTemplate` |
| Worker containers are disposable (auto-cleanup) | VERIFIED | `src/ishastra/core/k8s_job_runner.py`, `src/ishastra/core/worker_runner.py`, k8s TTL controller |
| Signed container images (cosign, keyless) | VERIFIED | CI `cosign-sign` job signs images keyless via `sigstore/cosign-installer`. Runs after `docker` job. |
| SLSA provenance (build attestation) | VERIFIED | CI `cosign-sign` job generates build provenance with `actions/attest-build-provenance` and pushes it to the registry. Release artifacts also get a provenance attestation. |

### 8. DNS and Network Controls

| Claim | Status | Evidence |
|-------|--------|----------|
| DNS resolution bypass prevention (operator-controlled) | PARTIAL | Documented in `docs/scope-gate/enforcement-matrix.md`. Not enforced by default; requires operator to configure gateway/firewall. |
| Redirect handling (follow/deny) | VERIFIED | `src/ishastra/core/probe.py` does not follow redirects; the `Location` target is scope-checked and recorded. |
| Broad network allowance (`allow_broad_networks`) | VERIFIED | Scope document field, gate checks it. Default `false`. |

### 9. Resource Management (New in 4.0)

| Claim | Status | Evidence |
|-------|--------|----------|
| Bounded queues with backpressure | VERIFIED | `Worker` uses `queue.Queue(maxsize=N)` and raises `AssessmentQueueFull` on overflow |
| Durable queue survives restart | VERIFIED | `sqlite_queue.py` (WAL) and `pg_queue.py` (`FOR UPDATE SKIP LOCKED`, visibility timeout, retries); `tests/integration/test_pg_queue.py` |
| Per-worker memory soft limit | PARTIAL | `Worker._maybe_check_memory()` samples **current** RSS (from `/proc/self/statm` on Linux) every 25 jobs, warns once and collects garbage above `ISHASTRA_WORKER_MEMORY_MB`. It does not hard-cap or kill work: the hard ceiling is the container or systemd memory limit |
| HTTP response size limits | VERIFIED | `ISHASTRA_MAX_BODY_BYTES` config, enforced in API middleware |
| Scanner output limits | VERIFIED | Truncation with warnings when output exceeds thresholds |
| Evidence bundle verification | VERIFIED | `core/bundle.py` `verify_bundle()`, used by `ishastra bundle --verify` |

### 10. Supply Chain

| Claim | Status | Evidence |
|-------|--------|----------|
| Pinned GitHub Actions (SHA) | VERIFIED | Checked all `.github/workflows/*.yml` `uses:` references: each is a 40-character commit SHA |
| Dependency constraints (`constraints.txt`) | VERIFIED | `constraints.txt` pins transitive deps, CI installs with `-c constraints.txt` |
| SBOM generation (Syft) | VERIFIED | CI `sbom` job generates SPDX-JSON |
| Vulnerability scan (Grype, Trivy) | VERIFIED | CI `sbom` (grype) and `container-scan` (trivy) jobs |
| Security gate fails on HIGH findings | PARTIAL | CI `security-gate` job runs `scripts/security_gate.py` with `security-gate-exceptions.json`; open PR checks currently fail at this gate on the 2026-12-19 snapshot. |
| License compatibility check | VERIFIED | CI `license-check` job |
| Dependabot vulnerability alerts | UNVERIFIED | Dependabot version-update PRs are configured in `.github/dependabot.yml`, but the Dependabot alerts API returns HTTP 403 "Dependabot alerts are disabled for this repository" (2026-12-19). |
| Secret-scanning clean | PARTIAL | GitHub secret scanning reports 2 open alerts on 2026-12-19, both AWS temporary key IDs used as fixtures in `tests/unit/test_check_secrets.py` and `tests/security/test_redaction_fuzzing.py`; proposed dismissal is pending review. |

---

## How to Use This Document

- **Operators**: Before deploying, review all UNVERIFIED and PARTIAL claims. Do not assume they are true in your environment.
- **Auditors**: Request evidence for VERIFIED claims (test logs, TLA+ model check output, CI run URLs).
- **Maintainers**: When a claim changes status, update this file and the corresponding documentation (README.md, SECURITY.md).

---

## Related Files

- `SECURITY.md` — Security policy and real-world limitations
- `README.md` — Project overview and limitations section
- `docs/security/threat-model.md` — Threat model
- `docs/scope-gate/tla-verification.md` — TLA+ verification details
- `docs/reliability.md` — Performance and reliability baselines
- `docs/compliance/nist.md` — NIST 800-53 control crosswalk
- `src/ishastra/core/bundle.py` — Signed evidence bundle build and verification
- `src/ishastra/core/worker.py` — Queue bound and RSS monitoring

---

*This document describes the claims made by this repository and the evidence behind them.*