# B3-ID Phase B — Clarification: Corrected-Tree Regression Duration Comparison

**Date:** 2026-11-19
**Subject:** `audit_output/B3_ID_PHASE_B_WAVE_1_CORRECTED_TREE_FULL_REGRESSION_REPORT.md`
**Nature:** add-only clarification of a mathematically incorrect duration statement. The original report is preserved unchanged (see §6). **No test result, failure identity, skip identity, or regression classification is affected** (§5).

---

## 1. Original wording requiring clarification

`B3_ID_PHASE_B_WAVE_1_CORRECTED_TREE_FULL_REGRESSION_REPORT.md` contains two statements describing the corrected-tree run's duration (1,142.46s) as having "returned" to the historical frozen band:

- **§10 (line 99), verbatim:**
  > "Interpretation [I]: this corroborates the transient-host-contention hypothesis for the prior failure — this run's duration (1,142.46s) also returned to the historical frozen band (957–1,064s), versus the prior run's 5,970.73s outlier."

- **§15 (line 135), verbatim:**
  > "The corrected tree has **no remaining unexplained regression evidence**: the only prior anomaly (single-walk 4.52s) did not recur, and duration returned to the historical band — corroboration, not proof (§10)."

**These statements are mathematically incorrect:** 1,142.46s exceeds the previous frozen-baseline maximum (1,064.43s) and is therefore NOT inside the historical frozen band. The error originated in the author's summary phrasing; the underlying raw numbers in the same report (§4 and §8) were correct and complete.

## 2. Corrected numerical comparison **[V]**

| Run | Duration (s) | vs this run (1,142.46s) |
|---|---|---|
| Baseline 2a (run of record, frozen) | 957.24 | this run **+19.4%** slower |
| Baseline 2b (frozen) | 1,040.42 | this run **+9.8%** slower |
| Baseline 3 (frozen) — previous frozen maximum | 1,064.43 | this run **+7.3% slower** |
| **Corrected-tree run (frozen)** | **1,142.46** | — |
| Previous Wave 1 outlier (pre-correction tree, frozen) | 5,970.73 | this run **80.9% faster** (outlier = 5.23× this run) |

## 3. Calculated percentage above the previous maximum **[V]**

(1,142.46 − 1,064.43) / 1,064.43 = 78.03 / 1,064.43 = **+7.3%** above the previous frozen-baseline maximum (run 3). Against the run of record (2a, 957.24s) the run is +19.4%.

**Corrected characterization:** the corrected-tree run is *substantially faster than the previous Wave 1 outlier* (−80.9%) *but approximately 7.3% above the previous frozen-baseline maximum* — an outlier of much smaller magnitude, within the spread already observed across the program's non-frozen runs (e.g., the Phase A full-suite run at 1,856s), but NOT a return to the frozen band.

## 4. Comparison with the prior Wave 1 outlier **[V]**

The pre-correction Wave 1 run measured 5,970.73s (5.23× this run; +422.6% vs the frozen maximum). The corrected-tree run at 1,142.46s removes the great majority of that excess (4,828.27s of it) while retaining a residual +78.03s (~7.3%) over the frozen maximum. The direction of the F-W1-2 corroboration is unchanged — the extreme contention state did not recur — but the magnitude claim is corrected per §3.

## 5. Confirmation: no test result or classification changes **[V]**

- Result counts: **3 failed / 5,242 passed / 75 skipped / 0 errors** — unchanged.
- Failure identities: the 3 historical baseline failures — unchanged.
- Skip identities: 75 / 56 nodes, identity-exact vs run 3 and the prior Wave-1 run — unchanged.
- Single-walk test outcome: **passed** — unchanged.
- Exit code: pytest actual exit code **1**, captured directly — unchanged.
- F-W1-2 classification: **UNRESOLVED with corroborating (not conclusive) transient-contention evidence** — unchanged; if anything the corrected magnitude makes the corroboration slightly less pronounced, which does not alter the classification.
- Population arithmetic (5,320 = 5,299 + 21) — unchanged.

## 6. Reference to the original report **[V]**

- Original: `audit_output/B3_ID_PHASE_B_WAVE_1_CORRECTED_TREE_FULL_REGRESSION_REPORT.md` — **sha256 `6bb84da7b5b4643af5503a0a140590ba9d5bb5a83702c263b2f5da4db6b6c836`, 11,563 B** — preserved unchanged (add-only policy; this clarification attaches to it rather than editing it).
- Raw log referenced: `wave1corr_regression.log` — `10ff156082da2f2a1bf411d40239e1416b85581597b571b6d95059fbef699771` (16,216 B).
- Baseline durations source: `audit_output/b3id_phase_b_baseline_normalized/RECONCILIATION.md` line 58 (957.24s / 1,040.42s / 1,064.43s).

*All re-gate documents citing the duration comparison should read it through this clarification.*
