# FR3_IMPLEMENTATION_REPORT.md

**Delivered:** 2026-11-15 (overnight execution, cztask §A1)
**Branch:** `fix/fr3-thread-cpu-budget` — commit **`3563a0eae4e50857e7e0cf547382bd4f97186d0f`**
**Parent:** `3d1ec9ce1e290f65fc40a0b9a94145d16dc33fd0` (the authorized integrated baseline — fast-forwardable, trees otherwise identical)
**Changed files (exactly the authorized two):** `core/regex_budget.py` (+28/−9 executable+docstring), `tests/test_redos_budget.py` (+401 additive, 2 import lines)
**NOT done by design:** integration into `feature/r2-multiecosystem-graph`, push, production, R3 — awaiting independent review + separate approval (cztask §E).

---

## 1. Executive verdict

**A1 (F-R3) is IMPLEMENTED AND VALIDATED at commit `3563a0e` — review-ready.** All gates from the approved proposal and cztask §C passed with exact reconciliations. The correction changes only the CPU *measurement scope* (process-wide → per-thread) at the six measurement lines; no threshold, enforcement, guard, audit, prefilter, or wall-telemetry behavior changed. **This report does NOT authorize integration.**

## 2. What changed

1. `core/regex_budget.py` — `time.process_time()` → `time.thread_time()` at exactly the six measurement lines (`timed_finditer` inline 838/842, guarded branch 861; `rule_finditer` per-line path 1060/1072/1125 — line numbers as of the pre-fix baseline). Docstring disclosure: `timed_finditer` (per-thread semantics, F-R3, guarded-branch = parent-coordination-only note), `rule_finditer` (aggregate cpu per-thread, line enforcement stays wall-driven), collector retention comment (per-thread since F-R3). Wall (`perf_counter`) untouched. `DEFAULT_BUDGET_MS=250`, `LINE_BUDGET_MS=50`, subprocess hard guard, static audit, literal prefilter: all unchanged.
2. `tests/test_redos_budget.py` — the approved 12-scenario concurrency matrix appended additively (no existing test modified; 2 import lines added: `contextlib`, `threading`).

## 3. Red-first evidence (pre-fix, baseline code)

**Calibration (design-time, evidence `audit_output/fr3/logs/phase1*.py/.txt`):** the proposal's contamination mechanism was confirmed AND refined empirically — single-rule windows do **not** reliably contaminate on this machine (spinner threads starve; wall inflates but recorded `process_time` stays at true scan CPU), while **multi-rule acceptance-shape windows do**: 8-spinner 5 MB scan → worst row 1343.8 ms (14.3× its quiet value), 8 rows over the 250 ms budget; 1-spinner → total 1.87×; 1 MB per-row → 7 rows outside a 2.5×+floor band. Windows `thread_time` ticks at **15.625 ms (GetThreadTimes, 64 Hz)** — every test band therefore carries an absolute floor cushion. The proposal's "sub-millisecond back-to-back resolution" claim was **NOT reproduced** (20,000 back-to-back calls show no positive delta); S9 asserts the calibrated tick bound instead (disclosed deviation, conservative direction).

**Red run (`red_run_matrix.txt`): 4 failed / 8 passed — exactly the proposal's expectations:**

| Scenario | Expected (proposal) | Observed pre-fix |
|---|---|---|
| S1 quiet 5 MB baseline | green (preservation) | green |
| S2 1-spinner band | partial red | **RED** — total 1187.5 > band 1040.6 (quiet 671.9) |
| S3 8-spinner decisive | **YES red** | **RED** — 9 rows over 250 ms budget (worst 1343.75), band blown |
| S4 genuine over-budget detected | green (preservation) | green |
| S5 per-row isolation under load | **YES red** | **RED** — NODE_REDOS_REGEX 359.4 ms under load |
| S6 multi-call collector | green | green |
| S7 structural pin | (strengthened to red) | **RED** — process_time present |
| S8 subprocess guard | green (preservation) | green |
| S9 Windows resolution | green | green |
| S10 telemetry shapes | green | green |
| S11 line path + line_guard | green (preservation) | green |
| S12 existing protections | green (preservation) | green |

S7 was upgraded from the proposal's "structural, no-red" sketch to a **red-capable structural pin** (asserts `thread_time()` ×6, `process_time()` ×0, "per-thread" disclosed in docstrings) — an intentional strengthening, documented here.

## 4. Post-fix validation — ALL GATES GREEN

| # | Gate | Result | Evidence |
|---|---|---|---|
| 1 | Redos module (13 existing + 12 new) | **25/25 passed** | `green_run_redos_module2.txt` |
| 2 | Gradle suite | **35/35 passed** | `green_run_gradle.txt` |
| 3 | Oracle two-direction | **reject exit 1** (stored pre-fix payload) / **accept exit 0** (fresh extraction) | `fr3_oracle_reject.txt`, `fr3_oracle_accept.txt` |
| 4 | W1 expected-graph comparison (fresh synthetic-tree scan) | **43/43, 0 wrong/missing/invented** | `fr3_w1_check.txt` |
| 5 | npm byte-stability | double-run identical (3856 raw = 2× lockfile dual representation); fingerprint-dedup **1928 = stored artifact 1:1**; content byte-identical modulo the `source` path field; canonical hash **`67e638d8` reproduced byte-exact** (stored order + stored path substitution) | `fr3_targeted_gates.txt` |
| 6 | Downstream zero leak | W1 payload: **0 CDX gradle entries, 0 SPDX gradle relationships**; probe constraint edge `('UNRESOLVED','GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY')` unchanged | `fr3_targeted_gates.txt` |
| 7 | Full regression | **27 failed / 5,044 passed / 67 skipped (24:06)** — reconciliation **exact: 5,032 + 12 new defs = 5,044** | `fr3_full_regression.log` |
| 8 | Failure identities | **27/27 byte-identical, sha256 head `f62c7e25`** | `fr3_failure_ids_norm.txt` (vs `h1_ff/logs/ff_failure_ids_norm.txt`) |

Single full-suite run; no reruns to manufacture a passing result (cztask §C).

## 5. Reconciliation accounting

- New test functions: exactly 12 (`test_fr3_s01`…`s12` naming scheme → `test_fr3_s1_*`…`test_fr3_s12_*`), one per approved scenario. 5,032 + 12 = **5,044 exact** ✓. No existing test removed, renamed, or modified (imports only).

## 6. Disclosed limitations and behavioural notes

1. **Intended correction (per proposal §4):** recorded `cpu_ms` values become per-thread figures; the collector's slowest-by-cpu retention now ranks accurate per-regex costs. Guarded-branch rows record parent coordination overhead only (unchanged semantics, now per-thread).
2. **Windows clock quantum:** `thread_time` on this platform updates at 15.625 ms ticks — per-row `cpu_ms` for scans below one tick records 0.0. Irrelevant at the 250 ms/50 ms budget scales; disclosed.
3. **S4 v1 → v2:** the first cut picked a rule-table entry by a plain wall threshold, which is boundary-noise-flaky and could select a rule whose budgeted (prefiltered) path finishes under the 1 ms probe budget — observed as a green-run failure during implementation (24/25). Rewritten to a deterministic non-suspect match-dense pattern (`[A-Za-z_$][A-Za-z0-9_$]*\s*\(` on the 512 KB bundle, budget_ms=1); the selection-based failure mode is impossible in v2. The red-phase status of S4 (preservation, green both sides) is unchanged in substance.
4. **Proposal deviation (evidence-based, conservative):** S2/S3/S5 use the multi-rule acceptance-shape window (the real gate's shape) instead of single-rule windows, because the calibration showed single-rule windows do not reliably exhibit the pre-fix contamination on this machine. The proposal's scenario intents (isolation under 1/8 threads; per-row budget under load) are preserved.
5. Post-fix contention inflation observed ≤ ~1.2× (multi-rule) / ≤ 2.3× (H1 single-rule reference) — inside every test band with ≥ 2× headroom to the 250 ms budget.

## 7. Independent review package

Everything a reviewer needs is under `audit_output/fr3/`; manifest in `fr3/REVIEW_PACKAGE.md`. Reproduction entry points:

- Red run: `pytest tests/test_redos_budget.py -k fr3` at `3d1ec9c` (pre-fix) — expected 4 red per §3.
- Green run: same module at `3563a0e` — 25/25.
- Targeted gates: `python audit_output/fr3/logs/fr3_targeted_gates.py` (oracle 2-direction, W1, byte-stability, leak).
- Identity diff: `fr3_failure_ids_norm.txt` vs `audit_output/h1_ff/logs/ff_failure_ids_norm.txt` (byte-equal).

## 8. Readiness statement

**READY FOR INDEPENDENT REVIEW.** Not integrated, not pushed, not deployed. Approval gates still open per cztask §E: review → FF integration of `fix/fr3-thread-cpu-budget` → (separately) A2 evidence branch disposition, production/push, R3.
