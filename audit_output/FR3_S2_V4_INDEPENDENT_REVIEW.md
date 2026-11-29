# FR3_S2_V4_INDEPENDENT_REVIEW.md

**Independent review of the S2 v4 measurement-window correction — 2026-11-16 · read-only**
**Subject:** commit **`5f3243104aff76c4688b98db6182642dfb12f5ee`** on `fix/fr3-s2-window-equivalence` (parent `972fbe30e6061a07a2b931e993dd8b7d6d6e6fab`; F-R3 implementation `3563a0e`), `audit_output/FR3_S2_V4_CORRECTION_REPORT.md`, `audit_output/fr3_s2_v4/`, prior review `audit_output/FR3_S2_INDEPENDENT_REVIEW.md`.
**Review independence:** all reproductions re-executed fresh under `audit_output/fr3_s2_v4_review/` (batteries n=50 runs with a value-capture instrument, a sabotaged-spinner negative control, and a 4-burner moderate-load condition). No source/test/commit changes; temp worktrees removed after use; dirty state preserved.

---

## Verdict: **ACCEPTED**

Every mandatory acceptance gate is met and independently reproduced. The measurement-window equivalence defect that caused the v3 rejection is structurally eliminated and runtime-proven (envelope-start → first-rule-window gap ≤ 0.098 ms across 50 instrumented runs; post-fix excess [−31.2, +0.0] ms over 20 runs). S2 discriminates deterministically in both directions and both contexts: **pre-fix 20/20 FAIL — every failure is the intended process-wide CPU contamination assertion — and post-fix 20/20 PASS**, plus 10/10 PASS under moderate competing CPU load. The 450 ms spinner floor is adequate: worst observed in-window spinner CPU across n=50 is 484.4 ms (margin 34.4 ms ≈ 2.2 ticks), the margin *widens* under load (min 687.5 ms), and a sabotaged-spinner control fails 3/3 on the floor assertion — insufficient spinner execution can never produce a pass. One non-blocking observation is recorded in §8.1 (worst-case floor margin is ~2.2 ticks, slightly thinner than the correction report's stated ≥3 ticks).

## 1. §7 History and scope — CLEAN

| Check | Result |
|---|---|
| `5f32431` changes only `tests/test_redos_budget.py` | ✓ (`git diff 972fbe3..5f32431 --stat`: 1 file, +110/−59) |
| Parent is exactly `972fbe3` | ✓ (`git rev-parse HEAD~1`) |
| `3563a0e` unchanged; three-commit series intact | ✓ (`3d1ec9c` → `3563a0e` → `972fbe3` → `5f32431` linear; `git diff 3563a0e..5f32431 -- core/` = empty — core changed only in `3563a0e`, +19/−9) |
| Dirty/untracked preserved | ✓ (`M data/.vuln_cache.json` + untracked set untouched throughout) |

## 2. §2 Independent measurement-window verification — all 8 points verified (code + runtime)

Verified from the committed code (`5f32431`), not from the correction report:

1. **`scanner.sast` imported before all windows** — module scope, `tests/test_redos_budget.py:59`; imported at *collection time*, long before the spinner exists. Runtime: `scanner_preimported_at_setup=True` in every instrumented run.
2. **No cold import/initialization/material setup inside the envelope** — `_run_js_rules` (line 450) contains no import and no setup; its body is the scan loop only. Before `tt0`: only `_fr3_bundle` (cached deterministic generation) and `begin_scan` (microsecond collector reset). Runtime: measured tt0→first-`timed_finditer` wall gap **≤ 0.098 ms across 50 runs** (max 0.098; typically 0.02–0.05) — no material work.
3. **`tt0` starts immediately before the scan** — `tt0 = time.thread_time()` is the statement before `rows = _run_js_rules(src)`; nothing between.
4. **First rule measurement begins immediately after `tt0`** — the gap probe above proves the first row's clock starts within 0.1 ms of the envelope start.
5. **Envelope ends immediately after the scan** — `external_thread_ms = (time.thread_time() - tt0) * 1000` is the next statement after `_run_js_rules` returns; spinner stop is *after* the envelope close (by design — the spinner is the contention source, not measured work).
6. **Spinner checkpoint covers the same interval** — `spinner.cpu_now` read at line 530 (before `tt0`) and line 534 (after envelope close); the checkpoint delta (`spinner_in_window`) is asserted ≥ 450 ms — activity is proven *inside* the rule-scan interval.
7. **Rows-non-empty guard** — first assertion (`assert rows and recorded_total > 0.0`), before any pass-capable assertion.
8. **Contamination before budget** — envelope assertion (msg: "process-wide contamination") precedes the budget assertion; every pre-fix failure in 20/20 runs carries the contamination message (§4).

Equivalence proof: post-fix `excess = recorded − external ∈ [−31.2, +0.0] ms` (20/20 runs) — the rows telescope the external window (drift bounded by the two boundary tick reads ≈ 2 × 15.625 ms), confirming the two measurement windows cover the same work.

## 3. §3 Spinner floor and envelope assessment

**Configuration reviewed:** floor 450 ms · allowance 300 ms · correction-report battery minimum 500 ms.

**Re-measured distributions (capture instrument; `fr3_s2_v4_review/logs/review_value_distributions.txt`):**

| Condition | n | sp_in_window min/med/max | excess min/max | Result |
|---|---|---|---|---|
| Normal, standalone (post) | 10 | 515.6 / 546.9 / 578.1 | −31.2 / +0.0 | 10/10 PASS |
| Normal, full-module (post) | 10 | 515.6 / 562.5 / 1234.4 | −31.2 / +0.0 | 10/10 PASS |
| **Moderate competing load (4 CPU burners on 8 logical CPUs), standalone** | 10 | **687.5 / 781.2 / 921.9** | −15.6 / +0.0 | **10/10 PASS** |
| Pre-fix reference (standalone + module) | 20 | 484.4 / 566 / 718.8 | +484.4 / +718.8 | 20/20 FAIL (contamination) |
| **All runs** | **50** | **min = 484.4** | | 0 floor failures |

**Margin determination:**
- Floor-vs-allowance requirement holds: 450 > 300 by 150 ms (10 ticks) — a passing floor proves competing CPU larger than the allowance overlapped the measured rows.
- Worst observed in-window spinner CPU = **484.4 ms** → margin over the floor **34.4 ms ≈ 2.2 ticks** (the correction report's "battery minimum 500.0" is superseded by this larger sample; the margin is thinner than stated but strictly positive in all 50 runs).
- Under moderate competing load the in-window spinner CPU **increases** (687.5–921.9 ms) — external load stretches the wall window and the spinner's accrual grows with it; the floor margin widens, it does not shrink. No fragility observed under any tested condition.
- **Negative control (sabotaged spinner, plugin-level only):** 3/3 runs FAIL on the floor assertion ("spinner burned only 0.0 ms … floor 450 ms"). The corrected test cannot pass when spinner execution is insufficient — the vacuous-pass path is closed empirically as well as structurally.
- Failure-mode direction: an over-high floor causes a false *failure* (fail-safe); it can never cause a false pass. 450 ms sits in the safe direction.

**Conclusion:** the 450 ms floor has **adequate margin** (not fragile) — with the worst-case margin (2.2 ticks) documented as a non-blocking observation (§8.1). No threshold adjustment is recommended as required; no artificial tuning was performed.

## 4. §4 Independent red-first reproduction — 40/40 exact

Temporary worktrees at `3d1ec9c` (pre) and `3563a0e` (post) with the corrected test file; historical commits untouched. Every run records module path + bytecode clock + sast binding via `v4r_capture.py` (`fr3_s2_v4_review/logs/`).

| Context | Pre-fix `3d1ec9c` | Post-fix `3563a0e` |
|---|---|---|
| Standalone S2 ×10 | **10/10 FAIL — 10/10 via the "process-wide contamination" assertion** (`clock=process_time` bound every run; excess +484.4…+718.8 ≈ sp_in_win exactly) | **10/10 PASS** (`clock=thread_time` every run; excess −31.2…0.0) |
| Full-module ×10 | **10/10 S2 FAIL via the contamination assertion** (4 failed/21 passed per run; red set S2 contamination + S3 band + S5 + S7) | **10/10 → 25 passed** |

- No collection error, exception, missing test, unrelated assertion, or skip counted as detection: per-run message classification (`review_battery_values.txt`) shows 20/20 pre-fix failures carry the contamination assertion; the four red-set tests fail on their own intended assertions in every module run.
- Implementation identity recorded every run: `…\S2V4R_PRE_WT\core\regex_budget.py` `clock=process_time` vs `…\S2V4R_POST_WT\core\regex_budget.py` `clock=thread_time` (bytecode-verified clock of the bound `timed_finditer`).

## 5. §5 Related-scenario verification (S3/S5/S10/S11) — no hoist side effects

Verified from `git diff 972fbe3..5f32431` hunk inspection + code reading:

| Concern | Finding |
|---|---|
| Altered initialization | `scanner.sast` now initializes at module collection instead of lazily inside tests. All consumers bind the **same module object** (`sys.modules` cache); rule tables are deterministic; no test consumes import-order-sensitive state. Suite-level inertness confirmed by the full-regression identity reproduction (§6). |
| Changed test order dependencies | none — test order is file order (unchanged); the `_FR3_BUNDLES` cache semantics (seed 42, per-process) are unchanged; S1/S2 share the 5 MB entry exactly as before. |
| Changed spinner lifetime | **no** — shared `_Spinner` class and `_spinners` context manager are byte-identical across the diff (the only `-`/`+` matches are docstring words inside `_SpinnerCpu`); `_SpinnerCpu` start/stop mechanics unchanged (only a float checkpoint write per chunk added). |
| Changed timing boundaries | S3/S5/S10 rows are per-`timed_finditer` windows — the lazy import never entered their rows even pre-hoist (it sat outside rule windows), so hoist changes **no values** for them; only wall time. S11 has no import inside any window. |
| Unintended shared state | module-global `sast` name added to the test namespace; function-local `from scanner import sast` in other tests rebind to the same cached module; no mutable shared state introduced. |

**Conclusion: no scenario required or received a change; the hoist is side-effect-free for S3/S5/S10/S11.**

## 6. §6 Regression and preservation gates — all reproduced

| Gate | Result | Evidence |
|---|---|---|
| ReDoS module | **25/25** | `review_module.txt` |
| Gradle suite | **35/35** | `review_gradle.txt` |
| Oracle two-direction | **reject exit 1 / accept exit 0** | `review_targeted_gates_stdout.txt` (11/11 PASS) |
| W1 | **43/43** | same |
| npm byte-stability | **`67e638d8`** (double-run identical; 1928 = stored 1:1; content identical modulo source path) | same |
| Full regression | **27 failed / 5,044 passed / 67 skipped (19:24)** | `review_full_regression.log` |
| Failure identities | **27/27 byte-identical, `f62c7e25`** | `review_failure_ids_norm.txt` |

No deviations to investigate.

## 7. Measurement-window proof summary

Structural (committed code): module-scope import (line 59); pure-scan `_run_js_rules` (450); boundary statements 528–536 with nothing material between `tt0` and the first row or after the scan; spinner checkpoints bracket the identical interval; assertions ordered vacuous-guard → contamination → floor → budget.
Runtime (50 instrumented runs): gap_wall ≤ 0.098 ms; post-fix excess [−31.2, +0.0] (telescoping); pre-fix excess ≡ sp_in_win (contamination fully inside the measured rows); negative control fails the floor when the spinner is starved.

## 8. Remaining reliability concerns

1. **Floor worst-case margin (non-blocking):** the largest review sample (n=50) puts the in-window spinner minimum at 484.4 ms — 34.4 ms (≈2.2 ticks) above the 450 floor, slightly thinner than the correction report's ≥3-tick characterization. Safe direction (over-high floor → false failure, never false pass); margin widens under load. Optional future tuning (e.g., 425 ms floor) would widen the safety margin while remaining >300 — **not required for acceptance**; any change would need its own red-first validation.
2. **Instrumentation hygiene (disclosed):** the review's capture plugin initially reconstructed `external` incorrectly for post-fix runs (wrapped internal clock reads polluted the sample); the *test's* internal measurement was always correct (the runs passed legitimately). Fixed (main[-1]−main[0]); post-fix batteries re-run (20 runs) with clean values. Pre-fix values were unaffected.
3. **Windows tick quantization:** all checkpoint deltas carry ±1 tick (15.625 ms) error; accounted for in the margins above and by the 300 ms allowance (≈19 ticks vs the observed ≤2-tick drift).
4. Context duality noted in the v3 review (standalone vs in-module first-call differences) is now moot for S2 — the hoist makes both contexts identical — and S3/S5/S10/S11 never relied on import placement.

## 9. Readiness statement

**ACCEPTED — the F-R3 implementation series (`3563a0e` + `972fbe3` + `5f32431`) is validated for the integration decision.** This review accepts the S2 v4 correction on independently reproduced evidence; it does not itself authorize integration (separate approval), merging, pushing, or R3.

**Review stopped here as instructed.** Ledger updated with this outcome.
