# Security alert triage

**Snapshot:** 2026-12-19, `main` commit `8126e17`. Counts below are what the GitHub API returned at that time, not estimates. Remote dismissals and merges are **not** changed in this snapshot; the dispositions below are the proposed triage pending owner approval.

| Source | Open at snapshot | Notes |
|---|---|---|
| Code scanning total | **325** | CodeQL 172, Trivy 107, OpenSSF Scorecard 46 |
| Severity mix | critical 1, high 29, medium 99, low 68, warning 1, note 127 | |
| Secret scanning | **2** | AWS temporary access key IDs used as test fixtures; validity unknown |
| Dependabot alerts | **disabled** | API returns HTTP 403: "Dependabot alerts are disabled for this repository". `.github/dependabot.yml` exists and Dependabot version-update PRs exist, but alert coverage is not claimed |
| Open pull requests | **6** | #1, #3, #4, #5, #6, #8 |

The previous snapshot (2026-12-18, commit `3ee08e9`) recorded all 328 alerts dismissed on that commit. The 2026-12-19 analysis on newer `main` (`8126e17`) reports open alerts again. Until those are reviewed and dismissed with current comments, the old "0 open" statement is not true.

## Proposed disposition by area

| Area / rule | Count | Proposed disposition | Written reason |
|---|---:|---|---|
| CodeQL `py/partial-ssrf` (`src/ishastra/core/probe.py`) | 1 critical | False positive | Host and port come from the gate's pinned `Destination`; only the path is attacker-influenced and is sent to that pinned socket. Keep the test coverage in `tests/security/test_scope_gate_adversarial.py`. |
| CodeQL `py/path-injection` (`src/ishastra/core/object_storage.py`) | 10 high | False positive | `_tenant_path()` resolves both tenant and object paths and checks `is_relative_to`; `list_objects()` also skips entries escaping the tenant directory. CodeQL does not model these checks. Tests: `tests/unit/test_object_storage.py`. |
| CodeQL `py/weak-sensitive-data-hashing` (`api/security.py`, `core/scim.py`, `core/key_scopes.py`) | 5 high | False positive | SHA-256 hashes 256-bit random API tokens, not user-chosen passwords; comparisons use constant-time equality. |
| CodeQL `py/clear-text-logging-sensitive-data` (`src/ishastra/cli.py`) | 4 high | Accepted risk (2) + false positive (2) | `ishastra vault read` intentionally prints the requested secret to the operator's own terminal; `vault list/inject` print key names or only a count. No server logs. Accepted-risk entries must carry an expiry date. |
| CodeQL `py/clear-text-storage-sensitive-data` (`scripts/generate-secrets.py`) | 2 high | Accepted risk with expiry | Local operator script intentionally writes generated secrets into mode-`0600` files; values are not printed. Re-approved until 2027-02-28 or fixed by changing the workflow. |
| CodeQL `py/incomplete-url-substring-sanitization` (tests) | 5 high | Test-only | Assertions about sanitised output in `tests/unit/*`. |
| Scorecard `CodeReviewID`, `MaintainedID`, `BranchProtectionID` | 3 high | Owner action / not a code bug | Branch protection, required reviews and multiple maintainers are repository settings; tracked in `docs/operations/startup-readiness.md`. |
| Scorecard `PinnedDependenciesID` | 40 medium | Accepted CI-tooling risk with expiry | Workflow `pip install` commands are constrained by `constraints.txt`; hash-pinning every CI install is accepted for now. |
| Scorecard `FuzzingID`, `CIIBestPracticesID`, `CITestsID` | 3 low/medium | Owner action | Register project / enable fuzzing; not runtime vulnerabilities. |
| CodeQL `py/log-injection` | 16 medium | Proposed false positive after per-site check | Interpolated values must pass `log_safe()`; keep the existing test coverage and re-check any new site. |
| CodeQL `py/stack-trace-exposure` | 1 medium | False positive | Public proof endpoint returns explicit bounded fields through `redact_text()`, not an exception object. |
| CodeQL quality notes (`py/empty-except`, `py/unused-global-variable`, `py/import-and-import-from`, `py/unused-import`, `py/repeated-import`, `py/cyclic-import`, `py/unused-local-variable`, `py/ineffectual-statement`, `py/polluting-import`, `py/unnecessary-lambda`, `py/use-of-exit-or-quit`) | 127 note/warning | Backlog | Low-severity code-quality findings; no security impact claimed. Fix opportunistically, do not hide with query filters. |
| Trivy `KSV-*` Kubernetes/Helm manifest warnings | 107 low/medium | Accepted manifest risk with expiry | Bundled monitoring example manifests; not the supported single-host Compose production path. Re-review or fix before Kubernetes becomes production-supported. |
| Secret scanning alerts (2) | 2 | Proposed false positive / test-only | AWS temporary key IDs are documentation-style test fixtures in `tests/unit/test_check_secrets.py` and `tests/security/test_redaction_fuzzing.py`; no live credential was found (validity unknown). Rotate if any real key is confirmed. |

## Confirmation needed before remote actions

Earlier dispositions used the API to dismiss alerts individually with a comment.
No remote dismissals or reopen actions were performed in this pass. After the
repository owner approves the table above, apply the dismissals with these
written reasons, or adjust any row first.

## Limitations

- The GitHub API does not expose a reliable per-alert "tool" field for all alert types; counts are grouped by `tool.name`.
- CodeQL and Trivy re-analyse `main`, so totals can change after each push.
- Accepted-risk items need an explicit expiry; an expired exception is treated as a new finding.
- No query or path filters hide alerts.
