# TASK6_REGRESSION_REPORT.md
## Phase F — Full Regression Validation · 2026-11-12

**Branch:** `fix/r1-identity-purl` @ `c350b07` · full suite
(`python -m pytest tests/ -q --tb=no -rf`), log:
`audit_output/logs/task6_full_regression.txt`.

| Suite | Passed | Failed | Skipped | Duration | Status |
|---|---:|---:|---:|---:|---|
| Full regression (4,889 tests) | 4,794 | 27 | 67 | 18:15 | ✅ no new regressions |
| Count-parity render (included above) | 5 | 0 | 0 | — | ✅ |
| New R1 tests (W1 9 + W3 8 + W2 15 = 32) | 32 | 0 | 0 | — | ✅ |

## Failure-identity comparison (identities, not counts)

Three independent full-suite runs compared by normalized test identity:

| Run | Commit | Failed | Log |
|---|---|---:|---|
| Baseline | `dcc5146` (2026-11-11) | 27 | `logs/baseline_full_dcc5146.txt` |
| R1 delivery | `c350b07` (2026-11-11) | 27 | `logs/r1_full_regression.txt` |
| **Task 6** | `c350b07` (2026-11-12) | 27 | `logs/task6_full_regression.txt` |

Identity diff (`logs/baseline_failure_ids_clean.txt` vs
`logs/task6_failure_ids.txt`): **empty — 27/27 identical, 0 new, 0 recovered**.

The 27 pre-existing failures (span-layer, dead-code, governance ledgers, fuzz,
self-scan, supply-chain trust, AIBOM conformance, framework taint) are the
documented GAP-10 population — unrelated to dependency scope, individually
identified in the failure-id files.

## Passed delta

4,762 (Task 4 baseline) → 4,794 (R1 and Task 6): +32, exactly the new R1 test
count. Nothing else moved.

## Verdict

No new regression failures; existing failures individually identified;
new R1 tests pass; full report-render parity passes. **Phase F gate: PASS.**
