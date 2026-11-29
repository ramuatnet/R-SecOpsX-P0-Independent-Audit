# FR3_INDEPENDENT_REVIEW.md

**Independent review of A1 (F-R3 implementation) — 2026-11-15 · read-only**
**Subject:** `audit_output/FR3_IMPLEMENTATION_REPORT.md`, `audit_output/fr3/REVIEW_PACKAGE.md`, `core/regex_budget.py` + `tests/test_redos_budget.py` at `fix/fr3-thread-cpu-budget` @ **`3563a0eae4e50857e7e0cf547382bd4f97186d0f`** (branch state verified; parent `3d1ec9c`).
**Review methodology:** static diff review + fresh reproductions (instruments under `audit_output/fr3_review/logs/`; all re-runs executed during this review, not taken from the implementation logs).

---

## Verdict: **ACCEPTED_WITH_DISCLOSED_LIMITATIONS**

The source fix is **correct and safe**: exactly the six measurement lines changed to per-thread measurement, zero enforcement/threshold/guard/wall behaviour touched, the red-first property is genuine and reproducible from the committed state alone, and the full regression reproduces byte-identically. **One test-robustness defect is registered (R-FR3-1, Medium): the S2 band is mis-calibrated and flakes post-fix** — a test-only correction (hygiene-class authorization) is required before `3563a0e`'s matrix can be called deterministic under ordinary machine load. The fix itself is safe to fast-forward on its own evidence; the S2 correction should land as a small follow-up test commit (it does not block the source change, but the report's determinism claims must be qualified until it lands).

## 1. Verification of the seven review points

**1.1 Six intended measurement sites — VERIFIED.** `grep` at `3563a0e`: `time.thread_time()` ×6 (lines 844, 848, 867 = `timed_finditer` inline + guarded branch; 1070, 1082, 1135 = `rule_finditer` exact-skip + aggregate), `time.process_time()` ×0. All three logical sites covered.

**1.2 No enforcement/threshold/guard/wall changes — VERIFIED.** The full source diff (`git diff 3d1ec9c..3563a0e -- core/regex_budget.py`) contains exactly: six measurement-line substitutions + three docstring/comment disclosures (collector retention comment, `timed_finditer` docstring incl. the parent-coordination note, `rule_finditer` aggregate-cpu note). Every `-`/`+` pair inspected; `DEFAULT_BUDGET_MS=250`, `LINE_BUDGET_MS=50`, `_GUARD_MIN_BYTES`, the subprocess worker, `_guarded_spans`, post-hoc wall logic, prefilter, static audit, and `filter_trace` wiring are byte-untouched. No other tracked file changed.

**1.3 The matrix genuinely distinguishes process-wide contamination from current-thread CPU — VERIFIED, with the S2 caveat (R-FR3-1).** Mechanism: pure-Python spinner threads are GIL-bound CPU sources invisible to `thread_time` of the calling thread but fully counted by `process_time`. Empirically: pre-fix red run (from the **committed** test file, materialized in a temporary worktree at `3d1ec9c` — no repo modification, worktree removed after) = **4 failed / 8 passed** (S2 band, S3 decisive budget+band, S5 per-row, S7 structural pin) — identical to the implementation's red evidence, proving the red-first property is reproducible from the committed state alone. Post-fix, S3/S5 pass in every run; S2's finding is below. S7's structural pin (×6 `thread_time`, ×0 `process_time`, "per-thread" disclosed) blocks silent metric regression. One honest scoping note: the matrix proves isolation under the multi-rule acceptance-shape scan (the real gate's shape); the calibration evidence shows single-regex windows do not reliably exhibit the contamination mechanism on this platform — the isolation claim is scoped to the gate shape, which is what the acceptance gate actually measures.

**1.4 Windows 15.625 ms resolution accommodation — VERIFIED.** S9 asserts the calibrated tick bound (first positive busy delta ≤ 31.3 ms = 2 ticks sampling slop; tick measured 15.625 ms), sleep exclusion (measured 0.000 ms over a 200 ms sleep), busy-tracking (156.2/~150 ms), and availability. Every test band carries an absolute floor cushion ≥ 2 ticks (50/75/100 ms); the 250 ms budget is ≫ tick. The proposal's "sub-millisecond back-to-back resolution" claim is confirmed NOT reproducible (20,000 back-to-back calls show no positive delta) — the implementation's conservative deviation is correct and disclosed.

**1.5 Red-first and post-fix evidence reproducible — VERIFIED (with R-FR3-1).** Red: reproduced from the committed state (above). Post-fix: ReDoS module re-run **24/25 in this review's first pass** — S2 failed where all overnight runs passed (flake caught by the review; see §2); gradle suite **35/35**; targeted gates **all green** on a review-scoped re-run (`fr3_review/logs/review_targeted_gates_stdout.txt`): oracle two-direction (reject exit 1 / accept exit 0), W1 43/43, npm byte-stability `67e638d8` byte-exact, downstream zero leak.

**1.6 Full regression identities — VERIFIED.** Independent full-suite re-run at `3563a0e`: **27 failed / 5,044 passed / 67 skipped (20:19)** — reconciliation exact (5,032 + 12 new); normalized failure identities **27/27 byte-identical, sha256 head `f62c7e25`** vs the stored baseline (`fr3_review/logs/review_failure_ids_norm.txt` vs `h1_ff/logs/ff_failure_ids_norm.txt`). Single run, no reruns.

**1.7 Commit contains exactly the authorized two files — VERIFIED.** `git show --stat 3563a0e`: `core/regex_budget.py` (+28/−9), `tests/test_redos_budget.py` (+401). The test diff is **purely additive** (0 deleted/modified lines; two hunks: +2 import lines, +401 appended block) — no existing test was touched. The pre-existing dirty `data/.vuln_cache.json` is excluded from the commit.

## 2. Findings of this review

**R-FR3-1 · Medium (test-only) · S2's total band is mis-calibrated — flaky post-fix.**
A 5-pass margin probe of S2's exact measurement (`s2_margin_probe.py/.txt`): **3 of 5 passes FAIL** the `1.4×quiet + 100 ms` band; observed post-fix contended/quiet ratios **0.97× / 1.47× / 1.91× / 1.58× / 1.78×**. The mechanism is not contamination (pass 1 at 0.97× proves unrelated-thread CPU is excluded) — it is the **calling thread's own GIL-switch/descheduling overhead**, which `thread_time` legitimately charges and which grows with contention. The approved proposal's own phase-3 data already showed per-scan thread inflation of **1.7–2.3×** under contention (78.1/109.4 ms vs ~46.9 quiet); the implementation's S2 band (1.4×) was calibrated against the 1-spinner *pre-fix* ratio (1.87×) under the incorrect assumption that post-fix inflation stays ≤~1.2× — the implementation report's "post-fix inflation observed ≤ ~1.2×" claim is **contradicted by this review's data** and is hereby corrected on the record. **Recommended correction (test-file only, hygiene-class authorization):** widen S2's whole-scan band to the empirically demonstrated envelope (≥ 2.5×quiet + 150 ms, mirroring S3's per-row band), or restructure S2 to per-row band assertions like S3. Until it lands, S2 is disclosed as load-sensitive.

**R-FR3-2 · Low (test-only) · thin headroom on the contended budget assertions.** S3/S5 assert every row ≤ 250 ms under 8-spinner load; the worst observed row under 1-spinner load reached **218.8 ms** (`NODE_PROTOTYPE_POLLUTION_MERGE`, quiet 78–94). Headroom ≈ 1.15× on the worst row under heavier contention than observed. Keep the budget assertions on quiet scans (S1, always green) and let contended scans assert bands; or disclose the risk. No failure has been observed at 8 spinners in any run.

**R-FR3-3 · Disclosure (bookkeeping).** The red-first evidence was produced with the pre-v2 S4; the committed matrix carries S4 v2 (deterministic probe). This review's red reproduction used the committed file and reproduced the same 4/8 split — so the committed red-first claim is self-contained; the v1→v2 evolution (and the one implementation-stage module rerun it caused) remains disclosed in the implementation report §6.3.

## 3. Verdict rationale

- Source correctness: **proven** (1.1–1.2, mechanism + S3/S5 isolation + red-first reproduction + identities).
- Gate determinism: **not fully proven** (R-FR3-1) — S2 flakes under ordinary load at a measured ~40–60% rate in the probe; the review's own module run caught it live. This is a test-quality defect, not a source defect; the 250 ms gate itself (S1, quiet) and the enforcement semantics are unaffected.
- Verdict **ACCEPTED_WITH_DISCLOSED_LIMITATIONS**: accept `3563a0e` as the F-R3 implementation of record; require the R-FR3-1 test correction as a follow-up hygiene task before the matrix is relied on as a deterministic gate in CI-like conditions; integration of `3563a0e` into the feature line remains **approval-gated and NOT performed** by this review.

## 4. Evidence index (this review)

| Artifact | Content |
|---|---|
| `fr3_review/logs/review_red_run.txt` | red reproduction from the committed state (temp worktree at `3d1ec9c`, worktree removed) — 4 failed / 8 passed |
| `fr3_review/logs/review_redos_module_postfix.txt` | post-fix module re-run — 24/25 (S2 flake caught live) |
| `fr3_review/logs/review_s2_flake_detail.txt` | standalone S2 re-run (passed — marginality demonstrated) |
| `fr3_review/logs/s2_margin_probe.py/.txt` | 5-pass S2 margin distribution — 3/5 FAIL, ratios 0.97–1.91× |
| `fr3_review/logs/review_gradle_postfix.txt` | gradle suite 35/35 |
| `fr3_review/logs/review_targeted_gates_stdout.txt` (+ driver) | oracle two-direction, W1 43/43, byte-stability `67e638d8`, zero leak — all green |
| `fr3_review/logs/fr3_review_full_regression.log` | independent full regression 27/5,044/67 (20:19) |
| `fr3_review/logs/review_failure_ids_norm.txt` | 27 identities byte-identical (`f62c7e25`) |

**Blocked until separately authorized:** FF integration of `fix/fr3-thread-cpu-budget`; the R-FR3-1 test correction commit; production/push; R3.
