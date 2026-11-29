# FR3_S2_V4_CORRECTION_REPORT.md

**Task:** S2 v4 — correct measurement-window equivalence (mandate per `audit_output/FR3_S2_INDEPENDENT_REVIEW.md`, which REJECTED `972fbe3`)
**Delivered:** 2026-11-16 · **Branch:** `fix/fr3-s2-window-equivalence` @ `972fbe3` (parent chain: `3563a0e` → `972fbe3` → this change; single local commit after all gates)
**Diff scope (§1):** exactly `tests/test_redos_budget.py`; `core/regex_budget.py`, production code, and all other test files untouched; pre-existing dirty state (`data/.vuln_cache.json` etc.) preserved and excluded.
**Raw evidence:** `audit_output/fr3_s2_v4/` (logs + results + scratch). **No merges, no pushes, no F-RG work, no R3.**

---

## 1. Executive verdict

**S2 v4 ACHIEVES DETERMINISTIC TWO-WAY DISCRIMINATION.** The window-equivalence defect is corrected (cold `scanner.sast` import hoisted out of every measurement window), the spinner-activity proof is measured *inside* the rule-scan window, and the contamination (envelope) assertion is asserted before the budget line so every pre-fix failure demonstrates the intended process-wide CPU contamination. Required acceptance: **10/10 pre-fix FAIL** and **10/10 post-fix PASS — met in BOTH standalone and full-module contexts (40/40 runs)**, every run's module path and clock binding on record. All standing gates green (module 25/25, gradle 35/35, oracle two-direction, W1 43/43, npm `67e638d8`, full regression 27/5,044/67, identities 27/27 `f62c7e25`).

## 2. Corrected measurement-window design (§2)

### Exact boundaries (test code, `tests/test_redos_budget.py`)

| Step | Line | Window effect |
|---|---|---|
| `from scanner import sast` | 59 (module scope) | **collection time** — the ~562 ms cold rule-table compile can never fall inside any window (the v3 defect) |
| `src = _fr3_bundle(5 * 1024 * 1024)` | 528 | bundle generation before all windows |
| `regex_budget.begin_scan()` | 529 | collector reset before all windows |
| `spinner_cpu_before = spinner.cpu_now` | 530 | in-window spinner checkpoint (before) |
| `tt0 = time.thread_time()` | 531 | **external envelope starts** |
| `rows = _run_js_rules(src)` | 532 | pure scan loop = the 43 rule windows (`timed_finditer` c0/finish pairs), **no imports, no setup** (the loop body is the only work) |
| `external_thread_ms = (time.thread_time() - tt0) * 1000` | 533 | **external envelope ends immediately after the scan** |
| `spinner_cpu_after = spinner.cpu_now` | 534 | in-window spinner checkpoint (after) |
| `spinner_in_window_ms = after − before` | 535 | **spinner CPU proven inside the measured rule windows** |
| `recorded_total = sum(rows)` | 536 | sum of the per-rule row windows |

**Window-equivalence demonstration:** the tt0 → first-row-window gap was measured at **0.00 ms in 24/24 calibration passes** (instrumented `timed_finditer` wrapper, `fr3_s2_v4/logs/v4_calibration.py`); post-fix `excess = recorded − external ∈ [−15.6, +0.0] ms` over 12 passes proves the row windows telescope the external window (drift bounded by the two boundary tick reads, ≈2 × 15.625 ms — the rows tile the same interval, so per-row tick errors cancel rather than accumulate). No import, initialization, report generation, or unrelated CPU work lies between `tt0` and the rule windows or inside `_run_js_rules` (its body is the scan loop only — the v3 `from scanner import sast` first statement is gone).

### Constants (§2B, evidence-calibrated — not adopted blindly)

| Constant | Value | Evidence |
|---|---|---|
| `_FR3_S2_ENVELOPE_MS` (allowance) | **300 ms** (retained) | post-fix drift observed [−15.6, +0.0] ms (calibration) — 300 ms ≈ 10–20× above; pre-fix excess minimum +515.6 ms leaves ≥215 ms detection margin |
| `_FR3_S2_SPINNER_FLOOR_MS` (in-window floor) | **450 ms** (raised from 250; **500 ms evaluated and rejected**) | requirement: floor > allowance. Spinner-in-window observed across 34 measurements: 500.0–1234.4 ms (calibration 24 runs: 515.6–1234.4; battery runs: 500.0–562.5). 500 ms was rejected as flake-thin (only 1 tick under the battery minimum of 500.0); 450 ms sits >300 by 150 ms (10 ticks) and ≥3 ticks below every observed minimum |

The floor measures **spinner CPU inside the rule-scan window** (`cpu_now` checkpoint delta), not whole-test CPU — satisfying §2B's requirement directly. A passing floor therefore proves competing CPU **larger than the allowance** overlapped exactly the measured rows.

### Assertion order (deliberate)

1. rows non-empty + `recorded_total > 0` (vacuous-pass guard);
2. **contamination (envelope)** — asserted *before* the budget line so every pre-fix failure demonstrates this assertion (mandate §4);
3. spinner-in-window floor (overlap proof);
4. budget preservation (retained, preservation-only).

## 3. Related-scenario inspection (§3) — `fr3_s2_v4/logs/scenario_boundary_inspection.txt`

| Scenario | Setup ops | Spinner boundaries | External CPU boundaries | Row boundaries | Competing CPU overlaps measured work? | Action |
|---|---|---|---|---|---|---|
| S3 (8-spinner isolation) | bundle + quiet scan (no spinner) | `_spinners(8)` wraps begin_scan + `_run_js_rules` | none (rows-vs-rows bands) | 43 `timed_finditer` windows | yes by construction | **no change** |
| S5 (per-row under load) | same, 1 MB | same | none | same | yes | **no change** |
| S10 (telemetry shapes) | bundle; shapes asserted | `_spinners(8)` wraps scan + forced breach | none (shape assertions) | 43 + 1 breach window | yes | **no change** |
| S11 (line path + guard) | pattern + 3-line source; quiet checks | `_spinners(8)` wraps `rule_finditer` calls | none (parity/guard assertions) | per-line walls + guard rows | yes | **no change** |

**The shared import hoist (the only cross-scenario effect, mandated by §2A) removes the hidden-phase risk from every scenario using `_run_js_rules` (S1/S3/S5/S10); S11 never had one (no imports inside its windows).** None of these scenarios compares a recorded-vs-envelope metric across differently-sized windows (the S2-v3 failure mode): S3/S5 compare rows-vs-rows through the same helper on both sides; S10/S11 assert shapes/parity/guard behaviour, immune to cpu magnitude. **No scenario-specific correction was required or made** — their code (assertions, bands, windows) is unchanged.

## 4. Red-first validation (§4) — 40/40 runs, both contexts, both implementations

Temporary worktrees at the historical commits (untouched; corrected test file copied in): PRE = `3d1ec9c`, POST = `3563a0e`. Every run logged module path + clock binding via `fr3_s2_v4/logs/v4_probe_plugin.py` (bytecode-verified clock of the bound `timed_finditer` + `sast.__file__`).

| Context | Pre-fix (`3d1ec9c`) | Post-fix (`3563a0e`) |
|---|---|---|
| Standalone S2 (10 runs) | **10/10 FAIL — every failure is the "process-wide contamination" envelope assertion**; `clock=process_time` bound in 10/10 | **10/10 PASS**; `clock=thread_time` bound in 10/10 |
| Full-module (10 runs) | **10/10 with S2 in the red set via the contamination assertion** (4 failed / 21 passed each run; red set = S2 contamination + S3 band + S5 budget/band + S7 structural pin) | **10/10 → 25 passed**; 25 `clock=thread_time` bindings per run |

- **Intended-detection form (mandate §4):** pre-fix failures carry the contamination assertion message, e.g. run 1: `recorded cpu total 1125.0 ms exceeds the calling thread's own CPU envelope (593.8 ms + 300 ms allowance) by 531.2 ms … spinner burned 562.5 ms INSIDE those windows` — excess ≈ in-window spinner CPU exactly as designed. No failure came from an exception, collection error, missing test, or unrelated assertion (`battery_summary.txt` classifies all 40 runs).
- **Implementation identity every run:** pre = `…\R-SecOpsX_S2V4_PRE_WT\core\regex_budget.py` `clock=process_time`; post = `…\R-SecOpsX_S2V4_POST_WT\core\regex_budget.py` `clock=thread_time` — recorded per run in `pre_*/post_*.txt`.
- Measured in-window spinner CPU in the battery (pre-fix): 500.0–562.5 ms — above the 450 ms floor with ≥3-tick margin; excess 475–531 ms ≥ 215 ms above the allowance. The discrimination no longer depends on the GIL-lottery: with the windows equivalent, contamination lands in the rows in **every** run.

## 5. Additional acceptance checks (§5) — all satisfied

| Check | Result | Evidence |
|---|---|---|
| Spinner activity verified inside the rule-measurement window | ✓ `spinner_in_window_ms` (checkpoint delta) asserted ≥ 450 ms; observed ≥ 500 ms in all measured runs | §2 table; `v4_calibration.txt`; battery messages |
| Envelope excludes cold imports/unrelated work | ✓ import at module scope; gap tt0→first row = 0.00 ms (24/24); post-fix excess ∈ [−15.6, 0.0] | §2 |
| Envelope detects contamination independently of the budget assertion | ✓ envelope asserted before budget; 10/10 pre-fix standalone + 10/10 pre-fix module failed on the **contamination** line before the budget line could run (assertion-order proof); the calibration's pre-fix worst rows (125.0–343.8 ms) include passes where no row would have breached 250 ms, so the envelope carries the detection on its own | `pre_*.txt` messages; `v4_calibration.txt` |
| No vacuous pass | ✓ rows-non-empty + in-window floor (a dead spinner fails the floor; the v3 hidden-phase escape is structurally gone) | §2 |
| Windows 15.625 ms quantization accommodated | ✓ allowance 300 ms ≈ 19 ticks vs ~2-tick boundary drift; floor margins ≥3 ticks; all tick-granular values observed | §2 constants |
| ReDoS module | **25/25** | `branch_module.txt` |
| Gradle suite | **35/35** | `branch_gradle.txt` |
| Oracle two-direction | **reject exit 1 / accept exit 0** | `v4_targeted_gates_stdout.txt` |
| W1 | **43/43** | same |
| npm byte-stability | **`67e638d8`** (double-run identical, 1928 = stored 1:1) | same |
| Full regression | **27 failed / 5,044 passed / 67 skipped (17:39)** — 5,032 + 12 = exact | `v4_full_regression.log` |
| Failure identities | **27/27 byte-identical, `f62c7e25`** | `v4_failure_ids_norm.txt` |

No deviation to investigate; nothing weakened or suppressed.

## 6. Evidence inventory (`audit_output/fr3_s2_v4/`)

- `logs/v4_calibration.py/.txt` — 12+12 distribution under v4 boundaries (excess, spinner_in_window, gap); set the constants.
- `logs/v4_probe_plugin.py` — per-run binding recorder (module path + bytecode clock + sast binding).
- `logs/pre_standalone_1..10.txt`, `post_standalone_1..10.txt` — standalone batteries (messages include recorded/external/in-window values).
- `logs/pre_module_1..10.txt`, `post_module_1..10.txt` — full-module batteries.
- `logs/battery_summary.txt` — machine-generated classification of all 40 runs.
- `logs/scenario_boundary_inspection.txt` — §3 related-scenario analysis.
- `logs/branch_module.txt`, `branch_gradle.txt`, `v4_targeted_gates*.txt`, `v4_full_regression.log`, `v4_failure_ids_norm.txt` — §5 gates.
- `results/`, `scratch/` — scan payloads and the materialized pre-fix module for calibration (no repo files modified).

## 7. Commit (§6)

One local commit on `fix/fr3-s2-window-equivalence` containing exactly `tests/test_redos_budget.py`, created **only after all gates passed** (§5 table all green first). The historical commits `3d1ec9c`/`3563a0e`/`972fbe3` are byte-unchanged (validation ran in detached temp worktrees). No merge, no push.

## 8. Readiness statement

**READY FOR INDEPENDENT REVIEW of the S2 v4 correction.** The window-equivalence defect documented in `FR3_S2_INDEPENDENT_REVIEW.md` is remediated with deterministic two-way discrimination (40/40 runs, both contexts) and evidence-based constants. Integration of the F-R3 line remains approval-gated and is NOT authorized by this report.
