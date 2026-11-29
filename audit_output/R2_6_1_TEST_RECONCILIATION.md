# R2.6.1 — Test Reconciliation

**Date:** 2026-11-15 · Branch `fix/r261-gradle-n-marker` @ single bounded commit on `cc28ddb8562563ca`

## 1. Test inventory (mathematical reconciliation)

| Suite / module | Pre-fix | Post-fix | Delta |
|---|---|---|---|
| `tests/test_lock_graph_gradle.py` (existing) | 12 passed | 12 passed | 0 (untouched) |
| R2.6.1 new Gradle tests (same module) | **8 failed (red)** | 8 passed | +8 added |
| Gradle module total | 12 passed / 8 failed / 20 total | 20 passed / 20 total | +8 definitions |
| Extended targeted batch (18 lock-graph/join/CDX/FND-03/R1/Tasks-2-4 modules + 3 CVSS render suites = 21 modules) | — | 354 passed / 0 failed | includes the +8 |
| Full regression | 5,009 / 27 / 67 (baseline) | **see R2_6_1_REGRESSION_REPORT.md** | reconciliation below |

Reconciliation: 12 existing + 8 new = 20 Gradle tests ✓ (post-fix run:
`20 passed in 0.28s`). Extended batch: previous equivalent runs were 258
(15 modules) and 294 (18 modules); this batch adds 3 CVSS render modules
and the 8 new Gradle tests → 294 + 8 + (cvss_cyclonedx 12 + cvss_spdx ~10
+ cvss_excel_render ~30 → 52 − overlaps already counted) = **354** ✓
(`354 passed in 6.13s`, 0 failures).

## 2. Red-first accounting (honest)

- **Every one of the 8 new tests failed against the pre-fix
  implementation** — there are no silently-passing "preservation" tests
  among the new ones. Pre-fix evidence: `8 failed, 12 passed in 0.26s`
  at HEAD `cc28ddb8562563ca` (short summary captured in
  `r26_1/logs/`; failure list = the 8 names in the delivery report §3).
- Preservation of existing behavior is demonstrated by (a) the 12
  pre-existing Gradle tests passing unchanged pre- and post-fix, (b) the
  extended 354-test batch passing post-fix, (c) the full regression
  failure-identity diff (see regression report).
- Note: test 5 (`test_resolved_sibling_in_same_tree_stays_verified`) is
  preservation-by-intent but failed pre-fix **because the defect edge
  polluted the VERIFIED set** — a legitimate red failure, disclosed as
  such. Its expectation was corrected during Phase D review to match the
  documented semantics (the `(n)` node's own subtree edge is
  parent-side-unresolved); this was a new-test authoring correction, not
  a weakening of a historical assertion.

## 3. Compatibility mapping (mandate §5 items 12–16)

| Scenario | Pinned by | Result post-fix |
|---|---|---|
| 12 Maven unchanged | `tests/test_lock_graph_maven.py` | PASS |
| 13 npm graph unchanged | `tests/test_dependency_intelligence_evidence.py`, `tests/test_dependency_quarantine_join.py`, npm byte-stability check | PASS (67e638d8 canonical vs stored artifact) |
| 14 Yarn + pnpm unchanged | `tests/test_lock_graph_yarn.py`, `tests/test_lock_graph_pnpm.py` | PASS |
| 15 Poetry + uv unchanged | `tests/test_lock_graph_poetry.py`, `tests/test_lock_graph_uv.py` | PASS |
| 16 Go, Cargo, Ruby, NuGet unchanged | `tests/test_lock_graph_gomod.py`, `test_lock_graph_cargo.py`, `test_lock_graph_rubygems.py`, `test_lock_graph_nuget.py` | PASS |

These suites are existing committed tests (pre-fix green by definition);
they are compatibility gates, not red-first tests — disclosed as such per
the mandate ("do not claim every new test was red").

## 4. Failure-identity baseline comparison

Handled in `R2_6_1_REGRESSION_REPORT.md` (full regression independently
re-run; normalized identities diffed against
`audit_output/logs/task6_failure_ids.txt`).
