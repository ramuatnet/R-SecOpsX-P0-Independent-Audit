# B-4 · R-FR3-2 S3/S5 Timing/Headroom Risk — Evidence Assessment (tasks.md §7)

**Date:** 2026-11-17 · **Type:** evidence assessment — **no runtime defaults, no production behavior, and no test assertions changed**
**Finding:** R-FR3-2 (Low, test-only) — `FR3_INDEPENDENT_REVIEW.md:34`; assessment `B1_B7_HYGIENE_BACKLOG_ASSESSMENT.md` §B-4 (classification D: investigate, fallback disclosure-close).
**Probe:** `b4_timing_probe.py` + `b4_timing_results.json` + `b4_probe_run.log` in this directory.

## 1. Concern under assessment

S3 (`test_fr3_s3_eight_spinner_isolation`, `tests/test_redos_budget.py:563`) and S5 (`test_fr3_s5_below_budget_under_concurrent_load`, `:616`) assert, under 8 CPU-bound spinner threads, that every per-rule `thread_time` row (a) stays ≤ the 250 ms budget (`DEFAULT_BUDGET_MS`) and (b) stays within its own load-adaptive band (2.5×quiet + floor 50 ms/75 ms). The original review measured a worst row of 218.8 ms (`NODE_PROTOTYPE_POLLUTION_MERGE`, quiet 78–94 ms) under **1-spinner** load ⇒ ≈1.15× headroom "under heavier contention than observed". Post-`3563a0e` the residual concern is per-thread CPU variance under GIL/wall-time contention. One **S3 flake event** (281 ms vs 250 ms budget) materialized once during the B-1 integration era (2026-11-17), was never reproducible, and is recorded as `PASS_WITH_DISCLOSED_FLAKE_EVENT` — proof the risk *class* is real in adverse environmental moments.

## 2. Controlled methodology

The probe replicates the exact S3/S5 methodology (same helpers: `_fr3_bundle`, `_run_js_rules`, `_spinners(8)`, same band constants) but **records** raw rows instead of asserting. 12 repetitions × (quiet scan + 8-spinner scan) × (5 MB S3 + 1 MB S5), run via `python -I` with the repo's committed code — no defaults changed. Light concurrent shell activity (grep/ls) was ongoing during the run — disclosed as an uncontrolled background factor.

**Environment:** Windows-11 10.0.26300, Python 3.14.3, AMD64, Intel Core (Family 6 Model 140, i-class mobile), 8 logical CPUs. Full details in `b4_timing_results.json.environment`.

## 3. Raw results (12 reps)

| Metric | S3 (5 MB, 8 spinners) | S5 (1 MB, 8 spinners) |
|---|---|---|
| Worst-row mean ± stdev | 144.5 ± 17.8 ms | 33.8 ± 9.0 ms |
| Worst-row max | **171.9 ms** | 46.9 ms |
| Min budget margin over reps | **78.1 ms** (headroom ratio ≥ **1.454×**) | 203.1 ms (≥ 5.33×) |
| Min band margin over reps | **3.1 ms** (rep 1) | 43.8 ms |
| Over-budget rows / out-of-band rows (12 reps) | **0 / 0** | **0 / 0** |
| Worst rule | `NODE_PROTOTYPE_POLLUTION_MERGE` (quiet this run 109.4–156.2 ms; loaded max 171.9 ms) | `NODE_PROTOTYPE_POLLUTION_MERGE` + `GENERIC_API_KEY_PASSWORD` / `GENERIC_NOSQL_INJECTION` (rotating) |

Per-rep log: `b4_probe_run.log` (every rep's worst row, min budget margin, min band margin); full per-rule rows: `b4_timing_results.json`.

## 4. Interpretation

1. **Budget margins are healthy under controlled contention on this machine** — worst loaded row 171.9 ms (max over 12 reps) vs 250 ms budget ⇒ ≥1.45× headroom under the exact contended load the tests assert. The original 1.15× figure was measured pre-fix with a different mechanism (process-wide contamination era) and under 1-spinner load; post-`thread_time` the contended worst row is materially lower.
2. **The isolation band, not the 250 ms budget, is the binding constraint** — rep 1's min band margin was 3.1 ms. The band scales with the machine's quiet values (2.5×quiet + floor), which themselves varied 109–156 ms for the worst rule this run — HIGHER than the original review's 78–94 ms quiet baseline, confirming quiet values are machine-dependent and the load-adaptive band is doing real work. A pathological quiet-vs-loaded ordering on another machine could breach the band before the budget.
3. **The flake event remains the decisive residual risk** — one historical 281 ms budget breach (31 ms over) proves environment-sensitive outliers exceed any margin measured here. 12 clean reps do NOT close the risk; per tasks.md §7 acceptance ("do not close based on one passing run") and the assessment's own discipline, closure on this evidence alone would be improper.
4. No assertion change is justified by this data: the assertions held 12/12 with the observed margins, and any margin/threshold change requires the S2-class 12+12 calibration study plus independent review (established discipline), which is out of scope here.

## 5. Disposition

**OPEN — retained, now with quantified evidence, plus a concrete disclosure recommendation.**

- **Recommended path (fallback option per the original review): disclose the risk** — a test-only docstring note in S3/S5 recording (a) the band is the binding constraint, (b) the one historical 281 ms flake event, (c) the measured ≥1.45× budget headroom / 3.1 ms min band margin on the reference machine. This is a test-file wording change → **requires separate authorization** (same class as R5's header hygiene; deliberately NOT done here).
- **If margins are ever to be changed:** commission the bounded contention-margin calibration study first (12+12 runs under calibrated load, S2 v3→v4 discipline), archive the study, re-validate assertions 12+12.
- **Do not** patch on observation alone, do not claim performance safety, do not change `thread_time` measurement or budget defaults (explicitly out of scope — tasks.md §7 step 5 honored).

## 6. Reproduction instructions

```
cd "D:\Data\Code test\R-SecOpsX_P0_AUDIT"
python -I audit_output/overnight_nov17/b4/b4_timing_probe.py 12
# outputs: audit_output/overnight_nov17/b4/b4_timing_results.json (+ console summary)
```

## 7. Acceptance (tasks.md §7)

Defensible evidence-based disposition delivered: **risk receives quantified margins (12-rep controlled study) + a disclosure recommendation; status remains OPEN** — no closure on passing runs, no production/test behavior changed.
