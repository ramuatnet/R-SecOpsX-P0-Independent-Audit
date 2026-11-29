# FR3_S2_INDEPENDENT_REVIEW.md

**Independent review of the R-FR3-1 S2 calibration correction — 2026-11-16 · read-only**
**Subject:** `audit_output/FR3_S2_CALIBRATION_REPORT.md`, `audit_output/fr3_s2/logs/`, `tests/test_redos_budget.py`, commit `972fbe30e6061a07a2b931e993dd8b7d6d6e6fab` (branch `fix/fr3-s2-test-calibration`, parent `3563a0eae4e50857e7e0cf547382bd4f97186d0f`).
**Review independence:** all reproductions re-executed fresh in this review with review-scoped evidence under `audit_output/fr3_s2_review/logs/`; no source, test, commit, or branch was modified.

---

## Verdict: **REJECTED**

The S2 v3 correction fails its mandatory acceptance gate: **"Original contamination detection: 10/10 FAIL against `3d1ec9c`" — this review observed 1/10 FAIL (9 false negatives)**, with the pre-fix `process_time` binding positively confirmed at test time. Root cause identified and quantified: S2's measurement windows are **not equivalent** — a hidden cold-import phase inside `_run_js_rules` sits inside the spinner/envelope window but outside every row's measurement window, so pre-fix contamination can (and usually does) hide there and the two measurement errors cancel. The test detects the original defect only when the GIL split lottery lands the spinner's CPU inside the rule windows. The correction as committed cannot be relied on to detect the defect it exists to detect. The F-R3 source fix (`3563a0e`) is unaffected by this verdict; the rejection applies to the test-only commit `972fbe3`.

## 1. §4 Diff and history review — CLEAN

| Check | Result |
|---|---|
| `972fbe3` changes only `tests/test_redos_budget.py` | ✓ (`git diff 3563a0e 972fbe3 --stat`: 1 file, +101/−21) |
| `3563a0e` unchanged | ✓ (checked out as parent; tree hash verified; `core/regex_budget.py` diff vs `3563a0e` empty at commit) |
| `972fbe3` has parent `3563a0e` | ✓ (`git rev-parse HEAD~1` = `3563a0eae4e5…`) |
| Correction branch has no unrelated changes | ✓ (exactly one commit over the parent) |
| Dirty/untracked files preserved | ✓ (`M data/.vuln_cache.json` + untracked set intact throughout the review) |

## 2. §2 Mathematical and behavioral review — the envelope math is sound but the measurement windows are not

**Item 1 — correct calling-thread interval: YES.** `tt0 = time.thread_time()` before `with _SpinnerCpu()`; `external_thread_ms = (time.thread_time() - tt0) * 1000` after `__exit__` (which joins the spinner) — the envelope spans the whole contended phase on the calling thread; verified against the committed code.

**Item 2 — equivalent workload windows: NO — this is the defect.** `recorded_total` sums the 43 rule rows whose clocks start at each rule's `c0` (inside `timed_finditer`), but the envelope (and the spinner) also cover `_run_js_rules`'s first statement: `from scanner import sast`. On a cold process that import compiles the scanner rule tables (measured: 562 ms process CPU standalone; under spinner GIL contention observed at **~7.1 s wall / ~7.1 s spinner CPU**). The rows never see that phase; the envelope's *caller* side does. In the observed passing runs the import-phase spinner CPU (~7100 ms) and the import-phase caller CPU (~600 ms) produce the exact cancellation seen in the data: `excess = recorded − external ≈ rules-spinner(578) − import-caller(600) = −22 ms` (measured −31.3…+15.6 ms). The pre-fix contamination therefore lands outside `recorded_total` and the assertion passes falsely.

**Item 3 — 300 ms allowance: justified for its stated purpose (post-fix quantization), but it cannot rescue the window mismatch.** Post-fix excess observed [−31.2, +0.0] ms (study) and [−31.3, +15.6] ms (this review's plugin runs); 300 ms ≈ 10× above. Theoretical worst-case row-quantization drift over 43 rows is 43 ticks ≈ 672 ms (disclosed); empirically the drift never exceeded 2 ticks. The pre-fix false-passes observed in this review occurred at excess ≈ 0 (cancellation), far below the allowance — a *larger* allowance would not help; only fixing the windows would.

**Item 4 — spinner-activity floor proves meaningful competing CPU: PARTLY.** `spinner.cpu >= 250 ms` is asserted and cannot be skipped; the spinner class cannot silently fail (a dead spinner yields `cpu ≈ 0 < 250` → hard fail; join-timeout raises). BUT the floor proves only that the spinner burned CPU *somewhere in the with-block* — in the false-negative runs it burned **7296–7687 ms, virtually all in the hidden import phase**, so the floor passed while the contamination escaped the rows. The floor as designed does not guarantee the contamination lands in the measured workload.

**Item 5 — vacuous pass when spinner threads fail to execute: guarded, but see item 4's weaker form.** Spinner failure → floor failure (fails, not passes). However, "spinner executes but its CPU lands in unmeasured phases" achieves the same false-negative effect — demonstrated 9/10 in this review.

**Item 6 — ≤250 ms budget preservation effective: YES structurally, probabilistically in practice.** The assertion executes first and did fire in run 1 of the review battery (worst row 281.25 ms) and in the implementation's validation battery (375–437 ms rows) — but row contamination is subject to the same phase-lottery; it is not a reliable detector either.

**Item 7 — reliably distinguishes process-wide vs per-thread measurement: NO.** Detection depends on where the spinner's CPU lands relative to the rule windows. Evidence: implementation battery 10/10 FAIL (contamination landed in rows) vs this review's battery 1/10 FAIL and four instrumented runs showing false PASS with the pre-fix binding confirmed (§3). Same code, same machine, hours apart — the discriminator is probabilistic.

**Specifically asked failure modes:**
- **Insufficient spinner activity:** not "insufficient" in aggregate (7.3 s burned) but **misallocated** — activity in unmeasured phases satisfies the floor while escaping the rows. CONFIRMED as a pass mechanism.
- **Measurement window excluding relevant work:** CONFIRMED — the cold `scanner.sast` import (and inter-rule gaps) are excluded from `recorded_total`.
- **Thread scheduling variability:** CONFIRMED as the amplifier — the GIL split between the spinner and the caller varied between ~50/50 (probe: contamination lands in rows → detect) and ~83/17 toward the spinner during the import (contamination hides → false pass).
- **Incorrectly sampled envelope:** the interval is sampled correctly per its definition, but the definition spans work that the rows do not measure — the equivalent-windows requirement (cgptask2 §2 item 2) is violated. CONFIRMED.
- **Exception or skipped assertion:** NOT possible — all three asserts execute; no skip paths (`pytest` reports 1 passed/1 failed on every run; the `E` artifacts in review logs were probe-plugin bugs in the *review's* instrumentation, disclosed in §3).

## 3. §3 Independent reproduction — evidence

| Gate | Expected | Observed | Evidence |
|---|---|---|---|
| Corrected S2 × 10 vs `3563a0e` | 10/10 PASS | **10/10 PASS** ✓ | `fr3_s2_review/logs/review_postfix_s2_1..10.txt` (all exit 0) |
| Corrected S2 × 10 vs `3d1ec9c` | 10/10 FAIL | **1/10 FAIL — GATE FAILED** | `fr3_s2_review/logs/review_prefix_s2_1..10.txt` (run 1 exit 1 via the budget line at 281.25 ms; runs 2–10 exit 0) |
| Full ReDoS module | 25/25 | **25/25** ✓ | `fr3_s2_review/logs/review_module.txt` |
| Gradle suite | 35/35 | **35/35** ✓ | `fr3_s2_review/logs/review_gradle.txt` |
| Full regression + identities | 27 / 5,032+12 / 67, `f62c7e25` | **27 / 5,044 / 67 (19:16), identities 27/27 byte-identical `f62c7e25`** ✓ | `fr3_s2_review/logs/review_full_regression.log`, `review_failure_ids_norm.txt` |

**Investigation of the reproduction difference (per §3, no threshold adjustments made):**

1. **Module binding is correct:** a pytest plugin probe printed the bound `regex_budget.__file__` = the `3d1ec9c` worktree file with `metric=process_time` at test setup — and disassembly of the bound `timed_finditer` bytecode shows `process_time` calls (86 calls = 2/rule × 43 observed). The false passes run against genuine pre-fix code.
2. **Rows are faithful:** in instrumented false-pass runs, `recorded_total` (1562.5) ≈ independent `process_time` delta over the rule span (1578.1). The rows are real process-wide measurements.
3. **The spinner's CPU is real but hidden:** spinner self-measured 7296–7687 ms of CPU while the whole-rule-span process delta was only ~1578 ms — the reconstruction closes exactly: spinner CPU split ~7100 ms during the hidden cold `scanner.sast` import + ~580 ms during the rules; import-caller CPU (~600 ms) in the external envelope cancels the rules-phase contamination (~578 ms) → `excess ≈ −31…+15.6 ms` → assertion passes. With the import outside the window (review probe, `s2_anomaly_probe.py`), the same pre-fix code fails 10/10 with `excess = +578…+906 ms = spinner-in-rules`.
4. **The implementation's 10/10 pre-fix FAIL was a favorable-luck sample**, not evidence of reliable detection: those runs fired the budget line with contaminated rows (375–437 ms) — the same lottery with the contamination landing inside the rule windows.

Cross-referenced numbers (all preserved in `fr3_s2_review/logs/`): `review_postfix_s2_*.txt`, `review_prefix_s2_*.txt`, `s2_anomaly_probe.py/.txt`, `s2_probe_plugin.py`, `s2_probe_plugin2.py`, `s2_probe_plugin3.py` (dual-clock capture: `rows=43 recorded=1562.5 external_tt=1593.8 process_delta=1578.1 spinner=7687.5 run_wall=9231`), `review_full_regression.log`, `review_failure_ids_norm.txt`, `review_module.txt`, `review_gradle.txt`.

## 4. Remaining test-reliability risks (beyond the verdict defect)

1. **Shared latent risk in S3/S5/S10/S11:** they invoke `_run_js_rules` inside spinner windows too, so a cold `scanner.sast` import hides contamination from their per-row bands identically. Severity is lower (8 spinners inflate row bands robustly when contamination lands in the rules; and in full-module runs the import is warm), but the same window-mismatch structure exists.
2. **Context-dependence:** S2 behaves differently standalone (cold import — lottery) vs inside the full module (warm import — rows cover the spinner window — detection works). A green full-module run does not prove standalone reliability.
3. **Quantization bound:** 43 rows × 15.625 ms ticks = 672 ms theoretical drift vs the 300 ms allowance — empirically ≤ 2 ticks today, but a future change in scan row-count would move this bound; the allowance is calibrated to today's 43-rule shape.
4. **Budget assertion headroom (R-FR3-2, carried from the previous review):** worst post-fix row observed 218.8–281.3 ms against the 250 ms cap — thin, and it fired spuriously in one post-fix-style run.

## 5. Required correction before acceptance (bounded, test-file only)

1. **Move `from scanner import sast` out of `_run_js_rules` to module import time** (outside all measurement windows) — restores the equivalent-windows property; the spinner window then equals the rows' span and `excess ≈ spinner-in-rules` deterministically.
2. **Raise the spinner floor above the envelope allowance** (e.g., floor 500 ms vs allowance 300 ms) so that guaranteed contamination provably exceeds the allowance: pre-fix `excess ≈ spinner ≥ floor > allowance` → deterministic FAIL; post-fix `excess ≈ quantization ≤ ~32 ms` → deterministic PASS; a weak spinner fails the floor rather than passing vacuously.
3. Keep the budget-preservation assertion but treat it as preservation-only (not the detector).
4. Re-validate: 10/10 post-fix PASS, **10/10 pre-fix FAIL both standalone and in-module**, plus the standing gates; consider an explicit standalone-collected CI entry for S2 to preserve the cold-context property.
5. Optionally apply the same window discipline to S3/S5/S10/S11 (import hoist alone fixes all of them).

## 6. Verdict rationale

- §4 static verification: clean — the commit is exactly scoped and the parent is intact.
- The design direction of S2 v3 (load-adaptive envelope over quiet-relative bands) is correct and the 2.5×quiet+150 rejection was properly evidenced.
- But the committed implementation violates the equivalent-workload-window requirement (§2 item 2), and the mandatory acceptance gate "10/10 FAIL against `3d1ec9c`" is **not met** (1/10 in independent reproduction, root-caused to a hidden phase, not to threshold tuning).
- Per cgptask2 §6 ("If any gate fails, investigate and report it. Do not conceal, suppress, or reclassify failures to obtain a green result."), the gate failure is reported as-is: **REJECTED — `972fbe3` must not be relied upon as the S2 stabilization; a corrected follow-up commit implementing §5 is required before the F-R3 branch series is accepted for integration.**

**Review stopped here as instructed.** No source/test changes, no commits, no merges, no pushes. Ledger updated with this outcome.
