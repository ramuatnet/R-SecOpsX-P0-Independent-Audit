# F-R3 — CPU Budget Isolation: Investigation & Remediation Proposal
## Investigation and Proposal ONLY · No Implementation · 2026-11-15

**Basis:** finding F-R3 from `H1_FINAL_REVIEW.md` / `H1_HYGIENE_REPORT.md` — the ReDoS budget gate measures **process-wide** CPU (`time.process_time()`), which counts CPU consumed by unrelated in-process threads, so the "per-regex" 250 ms acceptance gate is not deterministic under full-suite conditions (one historical flake).
**Starting state verified:** `feature/r2-multiecosystem-graph` @ `3d1ec9ce1e290f65fc40a0b9a94145d16dc33fd0`.
**Proposal in one sentence:** replace `time.process_time()` with **`time.thread_time()`** at all measurement sites in `core/regex_budget.py` — per-thread CPU is immune to unrelated-thread contamination, keeps the **250 ms budget, wall-clock telemetry, subprocess hard-guard and static audit exactly as they are** — with a red-first concurrency test matrix proving both isolation and continued over-budget detection.

---

## 1. Root cause [VERIFIED — experiment + code]

`core/regex_budget.py` measures the budget gate's CPU with
`time.process_time()` — **the CPU of the whole process, every thread
included** — while the module and function docstrings declare the intent as
"the machine-independent **per-regex** cost" (`regex_budget.py:831-833`,
`timed_finditer` docstring). Any other in-process thread accruing CPU
inside a measurement window inflates the recorded `cpu_ms` of that regex.
Under full-suite conditions (concurrent in-process thread activity from
earlier tests, plugins, workers), a JS-relevant regex whose true CPU is
~31-47 ms was once measured above the 250 ms budget → the single
historical flake (`R2_6_2_FINAL_REVIEW.md` run 1). Python 3.14.3, win32.

## 2. Three-site execution-path analysis (Phase 2) [VERIFIED by tracing]

All `time.process_time()` occurrences: **`regex_budget.py:838`, `:842`,
`:861`, `:1060`, `:1072`, `:1125`** — three logical sites:

### Site 1 — `timed_finditer` inline path (lines 823-865; measurement at 838/842)
1. **Operation:** one rule's `finditer` over the whole source (the T-0.5
   whole-source scan), plus the literal-prefilter exact-skip.
2. **Executing thread:** the calling thread (synchronous).
3. **Start/end:** `c0` at 838 before the prefilter/guard dispatch; end at
   842 in `_finish` after matching.
4. **Same thread:** YES — both calls are in the same synchronous frame.
5. **Contamination:** YES — `process_time` counts every thread's CPU in
   the window (the decisive experiment: 8 spinner threads inflate the
   whole-scan process-CPU total to **1218.8 ms** while per-thread CPU
   stays **78.1-109.4 ms**).
6. **Enforcement effect:** **none** — enforcement here is post-hoc
   *wall*-driven (`wall > budget` → REGEX_TIMEOUT row, matches KEPT) or
   the subprocess guard's child timeout; `cpu` never gates anything.
7. **Telemetry:** `record_check(rule_id, file, wall, cpu, matches)`; the
   collector keeps the slowest rows **sorted by cpu** ("CPU is the
   machine-independent cost signal") — so contaminated cpu also skews
   which rows are retained.

### Site 2 — `timed_finditer` guarded branch (line 861)
1. **Operation:** parent-side coordination for the subprocess hard-guard
   (`_guarded_spans` runs the regex in a killable `-I` child with
   `timeout=budget+grace`; the child enforces the hard stop).
2. **Executing thread:** the calling thread (the regex itself runs in the
   CHILD process — the parent measures only coordination overhead).
3. **Start/end:** same `c0` from 838; end at 861 after child
   communicate/kill/replay.
4. **Same thread:** YES.
5. **Contamination:** YES (same process-wide scope); note the child's CPU
   is invisible to the parent regardless of metric.
6. **Enforcement effect:** none from `cpu` — the guard's kill/timeout is
   child-side and wall-based.
7. **Telemetry:** same `record_check` row (cpu = parent overhead figure).

### Site 3 — `rule_finditer` per-line path (lines 1024-1130; measurement at 1060/1072/1125)
1. **Operation:** FND-05 line-scoped scan — per-line `finditer` with
   `LINE_BUDGET_MS = 50 ms` **wall** post-hoc telemetry per line, killable
   child (`line_guard`) for suspect patterns on long lines, aggregate
   post-hoc row if the whole call exceeds the default budget.
2. **Executing thread:** the calling thread.
3. **Start/end:** `c0` at 1060; ends at 1072 (exact-skip) and 1125
   (aggregate finish).
4. **Same thread:** YES.
5. **Contamination:** YES (same scope) — but note this site's cpu is
   **telemetry-only**: per-line enforcement is wall-driven
   (`wall_line > LINE_BUDGET_MS`) and the aggregate post-hoc breach is
   wall-driven (`wall > DEFAULT_BUDGET_MS and not breached`).
6. **Enforcement effect:** none from `cpu`.
7. **Telemetry:** `record_check` row; `record_timeout` rows also land on
   `filter_trace` (`regex_budget_exceeded` — "exceeded N ms **wall**
   budget") — **wall, not cpu**, so filter_trace semantics are untouched
   by a cpu-metric change.

**Not identical semantics:** Site 2's `cpu` is parent-overhead-only (the
regex runs in the child); Sites 1/3's `cpu` is the regex itself. All
three share the same defect (process-wide scope) and the same safe
correction (per-thread scope).

## 3. Timing-model comparison (Phase 3) [VERIFIED experimentally]

Experiment: `audit_output/fr3/logs/phase3_timing_model_comparison.txt`
(Python **3.14.3**, **win32**; 11 JS-relevant rules on the deterministic
5 MB bundle; 8 pure-Python spinner threads as the contention source).

| Metric | Quiet | Contended (8 spinners) | Verdict for a per-regex budget |
|---|---|---|---|
| `time.process_time()` (whole-scan) | — | **1218.8 ms** (includes all spinner CPU) | **WRONG** — contaminated |
| `time.thread_time()` (whole-scan) | — | **78.1 ms** / second pass **109.4 ms** | **CORRECT** — stays at true regex CPU; residual variance is the calling thread's own GIL-switch overhead |
| `time.perf_counter()` (wall) | — | **1242.2 ms** | Faithful to spec for telemetry, but machine/load-dependent — correctly NOT the gate metric |

`thread_time` basics verified on Python 3.14.3 / win32: available ✓;
**excludes sleep** (200 ms sleep → 0.000 ms delta) ✓; tracks CPU work
(141 ms busy work → 140.6 ms) ✓; sub-millisecond back-to-back resolution
probe ✓. Note: Windows `thread_time` uses `GetThreadTimes` — adequate for
250 ms / 50 ms budgets, with the caveat that its granularity makes very
small deltas noisy (irrelevant at these magnitudes).

**Conclusion:** `time.thread_time()` is the metric that correctly
measures the intended **per-regex** CPU budget under concurrent
in-process load. The thread-time total does retain some contention
variance (78.1 vs 109.4 across two contended passes — the calling
thread's own GIL-switch overhead), but both figures are far below the
250 ms budget, unlike `process_time`'s 4.7× contamination.

## 4. Blast-radius assessment (Phase 4) [VERIFIED by grep/trace]

| Consumer | Effect of switching cpu to per-thread |
|---|---|
| Enforcement (matches dropped/killed) | **None** — no enforcement reads `cpu`: post-hoc rows are wall-driven, hard stops are child-side |
| `regex_budget_exceeded` filter_trace rows | **None** — the message and trigger are wall-budget based |
| Collector `checks` retention (slowest-by-cpu) | Values become accurate per-regex costs (an **intended correction**); retention logic unchanged |
| ReDoS acceptance gate (`test_redos_budget.py:236`) | Becomes deterministic under concurrency (the intended correction); the CATASTROPHIC-pattern and guard tests unaffected |
| Subprocess hard guard | Unchanged — child timeout is wall-based; parent cpu row is overhead telemetry |
| Per-line limits (`LINE_BUDGET_MS`) | Unchanged — wall-driven |
| `as_metadata` payload rows | cpu_ms values change to per-thread figures — **intended behavioral correction**, disclosed |
| npm byte-stability / other extractors | None (core utility; gradle/npm untouched) |

**Intended vs accidental:** intended = per-thread cpu values + deterministic gate; guarded against accidental changes = wall/telemetry messages, budgets (250/50 ms), guard behavior, and all match semantics stay byte-identical.

## 5. Red-first test matrix (Phase 5 — proposed, not implemented)

All new tests in `tests/test_redos_budget.py` (module already owns the
gate fixtures). Where a scenario is preservation-only it is labelled as
such (honest red-first accounting, per the R2.6.1/R2.6.2 precedent).

| # | Scenario | Design sketch | Expected | Red pre-fix? |
|---|---|---|---|---|
| 1 | Single-thread baseline | quiet 5 MB scan; per-rule cpu ≤ 250 | PASS | no (preservation) |
| 2 | 1 unrelated CPU-intensive thread | spinner thread during the scan; **thread_time-based** worst-rule cpu stays ≤ 250 AND stays within a tolerance band of the quiet value | PASS (red vs process_time: the recorded value inflates) | partial |
| 3 | 8 unrelated CPU-intensive threads | as (2) with 8 spinners — the decisive isolation test: recorded per-rule cpu must NOT inflate toward 250 | PASS (red vs process_time: whole-scan process_cpu hits 1218.8) | **YES** |
| 4 | Regex genuinely exceeding its CPU budget | CATASTROPHIC-pattern probe / a rule forced over budget | still detected (timeout/guard row) | no (preservation) |
| 5 | Regex below budget under concurrent load | as (3), assert every rule below budget | PASS (red pre-fix) | YES |
| 6 | Multiple regex calls | multi-rule scan; collector rows consistent | PASS | no |
| 7 | Same-thread start/end | assert measurement pairs execute on one thread (structural: the API is synchronous; documented) | PASS | no |
| 8 | Subprocess hard-guard behavior | CATASTROPHIC on ≥ guard-min input → child kill + REGEX_TIMEOUT row | PASS (preservation) | no |
| 9 | Windows timing resolution | thread_time resolution probe + sleep exclusion assertions | PASS | no |
| 10 | Telemetry consistency | wall/timeout/filter_trace rows unchanged in shape; cpu values plausible (≤ wall + small overhead) | PASS | no |
| 11 | Production `rule_finditer` enforcement | per-line wall budgets + line_guard rows unchanged under contention | PASS | no |
| 12 | Regression of existing ReDoS protections | full existing redos module + static audit gate | PASS | no |

Security-preservation tests (4, 8, 12) prove no weakening; isolation tests (2, 3, 5) prove the correction.

## 6. Security-preservation analysis (Phase 6)

Unchanged by the correction: **250 ms per-regex budget**
(`DEFAULT_BUDGET_MS`), **static nested-quantifier audit**, **literal
prefilter**, **subprocess hard guard** (child kill + REGEX_TIMEOUT,
never a silent skip), **post-hoc wall-clock telemetry** (matches KEPT on
a post-hoc breach), **per-line 50 ms wall budgets + line_guard**,
**filter_trace integrity**. Only the CPU *measurement scope* changes
(process → thread). No threshold is touched. The correction **strengthens**
the gate: it removes false breaches caused by unrelated threads while
keeping genuine over-budget regexes detected (scenario 4).

## 7. Implementation proposal (Phase 7 — NOT executed)

**Files expected to change (2):**
1. `core/regex_budget.py` — `time.process_time()` → `time.thread_time()`
   at the six measurement lines (838/842/861 in `timed_finditer` incl.
   its guard branch; 1060/1072/1125 in `rule_finditer`). Docstring
   updates stating the per-thread semantics and why (F-R3). Wall
   (`perf_counter`) untouched. **No threshold, no enforcement logic.**
2. `tests/test_redos_budget.py` — the §5 concurrency matrix (new tests;
   no existing test modified except if a fixture needs a spinner helper —
   additive).

**Expected behavior per site:** Site 1 = per-regex CPU (the gate);
Site 2 = parent coordination CPU (documented child-invisible); Site 3 =
aggregate per-call CPU telemetry (line enforcement stays wall-driven).

**Compatibility considerations:** Python 3.7+ (`thread_time`); Windows
supported (`GetThreadTimes`); the `-I` subprocess worker measures its own
process independently (unaffected); other `process_time` uses in the
codebase (if any) out of scope.

**Platform-specific risks:** Windows `GetThreadTimes` granularity (coarse
for micro-deltas — irrelevant at 50-250 ms scales); per-thread CPU still
counts the calling thread's own GIL-switch overhead under contention
(honest inflation, bounded, ~1.5-2× observed at extreme contention — far
below budget).

**Rollback:** single bounded commit on a dedicated branch (`fix/fr3-cpu-budget-isolation`); `git revert` restores the previous behavior; no data/format migration.

**Regression acceptance criteria:**
1. Red-first concurrency tests reproduced pre-fix (the contamination
   inflation is observable; the thread-time assertion fails).
2. Post-fix: redos suite green including scenarios 2/3/5 under 8-thread
   contention; scenario 4 still detects genuine over-budget.
3. Full regression: identities 27/27 byte-identical (`f62c7e25`); counts
   reconciled exactly (+N new defs).
4. npm byte-stability `67e638d8`; W1 43/43; gradle 35/35; oracle
   two-direction unchanged.
5. Telemetry shape unchanged (wall/filter_trace/rows); only cpu values
   become per-thread (disclosed).

## 8. Acceptance criteria (summary)

- Isolation proven: unrelated-thread CPU does not inflate per-regex cpu
  under 1- and 8-thread contention (new tests, red-first).
- Detection preserved: genuine CPU over-budget still detected; guard and
  audit layers intact.
- Determinism: repeated contended runs produce stable gate results.
- No weakening: budget/thresholds/audit/guard unchanged; honest red-first
  accounting; every count reconciled.

---

## Completion gate statement

- **F-R3 is fully understood:** root cause = process-wide CPU measurement
  at three sites; enforcement is wall/child-driven so the defect's impact
  is the acceptance gate + telemetry accuracy.
- **A safe, deterministic remediation IS possible:** per-thread CPU
  measurement (`thread_time`) at all sites, validated experimentally on
  Python 3.14.3/win32 (isolation under 8-thread contention; sleep
  exclusion; resolution).
- **Approval required to implement:** a dedicated R2.6.3-class (F-R3)
  implementation authorization — bounded 2-file change, red-first
  concurrency matrix, full gates. This proposal does NOT authorize it.

**Stopping. No source, test, or threshold changes were made; only this
proposal and its experiment evidence (`audit_output/fr3/logs/`) were
created.**
