# FR3_S2_CALIBRATION_REPORT.md

**Task:** R-FR3-1 — stabilize the F-R3 S2 test (cgptask2.md, authorized 2026-11-15/16)
**Delivered:** 2026-11-16 (overnight session)
**Branch:** `fix/fr3-s2-test-calibration` @ **`972fbe3`** — single commit, parent **`3563a0e`** (the F-R3 implementation commit, byte-unchanged)
**Diff:** exactly `tests/test_redos_budget.py` (+101/−21); `core/regex_budget.py` and every other file untouched; pre-existing dirty state (`data/.vuln_cache.json` etc.) preserved and excluded from the commit.
**NOT done by design:** merge, push, production, R3 (standing approval boundaries; cgptask2 §7 truncates at "Do not merge or" — the no-merge/no-push boundaries were applied as written in every prior authorization).

---

## 1. Executive verdict

**R-FR3-1 is CORRECTED at `972fbe3` — all acceptance gates green.** S2 was redesigned (v3) from a quiet-relative ratio band to a **load-adaptive calling-thread CPU envelope invariant** after the mandated calibration study **rejected** the proposed `2.5×quiet+150` threshold (it passes 6/12 pre-fix runs — detection lost). The corrected S2 passes **10/10** against the F-R3 implementation and fails **10/10** against the pre-F-R3 baseline, with a ≥2.2× separation margin below the pre-fix contamination minimum and ~10× above the post-fix envelope maximum. No source file changed; the F-R3 fix itself is untouched.

## 2. Mandatory pre-change verification (§3) — all verified

1. Repository root `D:\Data\Code test\R-SecOpsX_P0_AUDIT`; starting branch `evidence/real-gradle-validation` @ `3d1ec9c` (end state of the review task).
2. `3563a0eae4e50857e7e0cf547382bd4f97186d0f` verified; parent `3d1ec9ce1e290f65fc40a0b9a94145d16dc33fd0` verified.
3. F-R3 implementation confirmed unchanged (the correction branch is created from exactly `3563a0e`; `core/regex_budget.py` diff vs `3563a0e` is empty at commit time).
4. Current S2 (v1) + the complete R-FR3-1 review evidence inspected (`FR3_INDEPENDENT_REVIEW.md` §2, `fr3_review/logs/s2_margin_probe.py/.txt`).
5. Working-tree status recorded: `M data/.vuln_cache.json` + untracked `audit_output/`, `data/.intel_feed_cache.json`, `data/.maven_pom_cache.json`, `data/outputs/`, juice-shop zip, `p0_acceptance_out/` — all preserved, none reset/stashed/cleaned.
6. Branch `fix/fr3-s2-test-calibration` created from exactly `3563a0e`.

## 3. Calibration study (§4 — evidence-driven, distributions preserved)

Instrument: `audit_output/fr3_s2/logs/s2_distribution_study.py` → `s2_distribution_study.txt`. **12 passes per implementation, alternating** (pre-fix module materialized from `git show 3d1ec9c:core/regex_budget.py` into the scratch dir — no repo modification). Each pass measures: quiet_total, contended recorded_total, **external calling-thread envelope** (`time.thread_time()` delta around the contended phase), spinner CPU actually consumed, excess = recorded − external, worst row.

| Distribution | PRE-FIX (`process_time`, 12 passes) | POST-FIX (`thread_time`, 12 passes) |
|---|---|---|
| excess = recorded − external | **+671.9 … +1390.6 ms** (median +1171.9) | **−31.2 … +0.0 ms** (median −15.6) |
| ratio recorded/quiet | 1.96× … 3.53× | 0.90× … 1.73× |
| spinner CPU (source activity) | 687.5 … 1437.5 ms | 953.1 … 1437.5 ms |
| band `1.4×q+100` (v1) | 0/12 pass | **8/12 pass — the R-FR3-1 instability** |
| band **`2.5×q+150` (proposed)** | **6/12 pass — REJECTED** | 12/12 pass |
| **envelope `excess ≤ 300 ms`** | **0/12 pass — detects 12/12** | **12/12 pass** |

**Findings of the study:**
1. **The proposed `2.5×quiet+150` threshold is REJECTED** — it passes 6/12 pre-fix runs because the 1-spinner pre-fix contamination ratio (1.96–3.53×) **overlaps** the post-fix GIL-overhead ratio (0.90–1.73×). Any relative quiet-based threshold wide enough to be stable post-fix silently loses the original defect. (§4 anticipated exactly this: "If a relative threshold alone cannot reliably distinguish the two implementations, redesign S2…")
2. **The load-adaptive envelope separates by construction**: post-fix the recorded rows ARE the calling thread's CPU (excess = clock quantization only: never above +0.0 ms in 12 passes); pre-fix the recorded rows additionally contain the spinner's CPU (excess +671.9…+1390.6 ms).
3. Contamination source always active (spinner ≥ 687.5 ms in every pass) — the envelope assertion is provably meaningful.
4. Windows 15.625 ms quantization accounted for: the observed post-fix excess spread (44 ms) is ~3 ticks; the 300 ms allowance gives ~10× headroom above it while remaining ≥2.2× below the pre-fix contamination minimum. (Theoretical worst-case per-row quantization over 43 rows is 43 ticks ≈ 672 ms — noted honestly; the empirical distribution is ~20× tighter, and the allowance was set from the measured distribution per §4, with the theoretical bound disclosed.)

## 4. The correction (S2 v3)

`tests/test_redos_budget.py` only — three hunks:
1. **Constants:** `_FR3_TOTAL_MULT/_FR3_TOTAL_FLOOR` (v1 band) removed; `_FR3_S2_ENVELOPE_MS = 300.0` and `_FR3_S2_SPINNER_FLOOR_MS = 250.0` added with the calibration rationale inline; the stale header claim "post-fix inflation ≤ ~1.2x" corrected (it was wrong — R-FR3-1).
2. **`_SpinnerCpu` class** (S2-only, CPU-accounting spinner) — kept separate from the shared `_Spinner` so the other scenarios' helper code path is byte-identical.
3. **S2 renamed `test_fr3_s2_one_spinner_thread_band` → `test_fr3_s2_one_spinner_thread_envelope`** (disclosed rename; the 12-scenario mapping and `-k fr3` selection are unchanged) with the v3 body: one contended phase under `_SpinnerCpu(1)`, asserting
   - every recorded row ≤ 250 ms (preservation, retained from v1),
   - `spinner.cpu ≥ 250 ms` (contamination source provably active),
   - `recorded_total ≤ external_thread_delta + 300 ms` (the isolation invariant).
   The quiet-relative comparison is gone (its distributions overlap; the envelope subsumes it load-adaptively). Failure messages carry all measured values for diagnostics.

Not weakened into incapability: the corrected S2 detects the original defect **10/10** (§5) — stronger than v1, which the review had measured failing only ~40–60% post-fix and which the wider threshold would have made blind half the time pre-fix.

## 5. Red-first validation (§5) — all reproduced

| Requirement | Result | Evidence |
|---|---|---|
| Current S2 instability reproduced post-fix (pre-change) | Review module run caught it live (24/25); review margin probe 3/5 FAIL; study ratio-band 8/12 pass | `fr3_review/logs/*`, `fr3_s2/logs/s2_distribution_study.txt` |
| Original contamination reproduced pre-fix (pre-change) | 12/12 passes contaminated (excess +671.9…+1390.6 ms; ratios 1.96–3.53×) | `fr3_s2/logs/s2_distribution_study.txt` |
| Corrected S2 vs `3563a0e`, 10 repeated runs | **10/10 PASS** | `fr3_s2/logs/postfix_s2_run_1..10.txt` (all exit 0) |
| Corrected S2 vs `3d1ec9c`, 10 repeated runs | **10/10 FAIL** (all via defect detection) | `fr3_s2/logs/prefix_s2_run_1..10.txt` (all exit 1; 10/10 fire the preservation assertion — pre-fix contamination drives a row to 375–437 ms > 250; the envelope line is independently validated 12/12 by the study instrument) |
| Other 11 scenarios unchanged | diff = 3 S2-only hunks (code-identity); post-fix module **25/25**; pre-fix module **4 failed / 21 passed** with exactly the intended red set (S2/S3/S5/S7) | `fr3_s2/logs/review_module_postfix.txt`, `fr3_s2/logs/prefix_module_full.txt` |

## 6. Acceptance gates (§6) — ALL GREEN

| Gate | Result | Evidence |
|---|---|---|
| Corrected S2 repeated-run validation vs `3563a0e` | **10/10 PASS** | `fr3_s2/logs/postfix_s2_run_*.txt` |
| Original contamination detection vs `3d1ec9c` | **10/10 FAIL** | `fr3_s2/logs/prefix_s2_run_*.txt` |
| Complete ReDoS module | **25/25 PASS** | `fr3_s2/logs/review_module_postfix.txt` |
| Gradle suite | **35/35 PASS** | `fr3_s2/logs/gradle_suite.txt` |
| Oracle two-direction | **reject exit 1 / accept exit 0** (unchanged) | `fr3_s2/logs/s2_targeted_gates_stdout.txt` |
| W1 | **43/43 PASS** | same |
| npm byte-stability | **`67e638d8` unchanged** (double-run identical; fingerprint-dedup 1928 = stored 1:1; content identical modulo source path) | same |
| Full regression | **27 failed / 5,044 passed / 67 skipped (23:01)** — 5,032 pre-existing + 12 F-R3 = 5,044 exact | `fr3_s2/logs/s2_full_regression.log` |
| Failure identities | **27/27 byte-identical, `f62c7e25`** | `fr3_s2/logs/s2_failure_ids_norm.txt` |

No gate was reclassified or suppressed; no rerun-until-green was performed (each gate ran once except the S2 repeated-run validations, which the task mandates at N=10).

## 7. Commit (§7)

- **`972fbe3`** on `fix/fr3-s2-test-calibration` (parent `3563a0e`; `3563a0e` and its content byte-unchanged).
- Final diff: exactly `tests/test_redos_budget.py` (+101/−21).
- One local commit; no merge, no push (boundaries applied; §7 truncation noted).
- Residual branch pointers: `fix/fr3-thread-cpu-budget` @ `3563a0e` (fast-forwardable to the correction), `evidence/real-gradle-validation` @ `3d1ec9c`, `feature/r2-multiecosystem-graph` @ `3d1ec9c` — all untouched by this task.

## 8. Readiness statement

**READY FOR INDEPENDENT REVIEW of `972fbe3`.** This correction closes R-FR3-1 (the last open Medium finding against the F-R3 change). Integration of the F-R3 line (`3563a0e` + `972fbe3`) into `feature/r2-multiecosystem-graph` remains **approval-gated and NOT performed**. Approval gates still open: review of this correction → FF integration decision → F-RG-2/F-RG-1 remediation authorizations → production/push → R3.
