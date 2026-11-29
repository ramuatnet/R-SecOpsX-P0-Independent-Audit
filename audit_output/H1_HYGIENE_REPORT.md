# H1 Hygiene — F-R2 Docstring & F-R3 ReDoS Test Stability · REPORT
## 2026-11-15 · Branch `fix/h1-fr2-docstring` @ `3d1ec9ce1e290f65fc40a0b9a94145d16dc33fd0` (single commit from `04e4bde`; NOT merged — awaiting independent review and separate integration approval)

**Status: `ACCEPTED_WITH_DISCLOSED_LIMITATIONS`** — F-R2 corrected (documentation-only); F-R3 root-caused with mechanism evidence and **deferred** per the mandate (the incident is not reliably reproducible; no speculative fix applied).

---

## 1. F-R2 — stale `_parse_node` docstring (CORRECTED)

**Finding (from `R2_6_2_FINAL_REVIEW.md`):** the `_parse_node` inline docstring still described the R2.6.1-era semantics — "`(c)` marks a constraint-selected version that IS in use" — contradicting the implemented R2.6.2 behavior and the corrected module docstring.

**Correction (documentation-only; no executable logic touched):** the inline docstring now states exactly the mandated semantics:
- `(c)` identifies a **dependency constraint, not an in-use dependency**;
- constraint-only entries are **disclosed as UNRESOLVED** (`GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY`) with the constraint version as a qualifier;
- constraint entries **never independently create a VERIFIED dependency edge or fingerprint**;
- `(n)` continues to represent unresolved dependency output per R2.6.1.

Consistency verified against the module-level docstring (which already carried the corrected R2.6.2 semantics — the two now agree). Diff: `analysis/lock_graph/gradle.py`, 1 file, **+7/−3, docstring lines only**.

**Assurance that no behavior changed:** `python -m pytest tests/test_lock_graph_gradle.py` → **35/35** (identical result pre/post change); gradle extraction double-run byte-identical; oracle two-direction unchanged (reject exit 1 / accept exit 0); full regression 27/5,032/67 with identities 27/27 identical.

## 2. F-R3 — environment-sensitive ReDoS budget test (ROOT-CAUSED; DEFERRED)

### 2.1 What the test validates

`test_redos_budget.py::test_5mb_minified_js_no_regex_exceeds_budget`
(`tests/test_redos_budget.py:236`) asserts the **task.md T-0.5 acceptance:
scanning a 5 MB deterministic minified-JS bundle must not let any single
JS-relevant regex exceed the 250 ms budget** (`DEFAULT_BUDGET_MS = 250`,
`core/regex_budget.py:51`). Classification per the mandate's four options:
**an absolute per-regex CPU budget on a fixed synthetic input** (a
resource limit) — measured via **CPU time, not wall-clock** (the test
explicitly does NOT assert wall-clock: "wall-clock telemetry may
legitimately fire on a loaded machine"; the subprocess hard-guard for
statically-suspect patterns must also never fire). The security layers
(static nested-quantifier audit + literal prefilter + subprocess
hard-guard emitting `REGEX_TIMEOUT`) are unchanged and intact.

### 2.2 Root cause (mechanism) [VERIFIED by experiment]

The gate measures `time.process_time()` (`core/regex_budget.py:838,842`) —
**process-wide CPU, which includes EVERY thread of the process**. The
module's own claim ("a loaded machine cannot flake the 5 MB budget") holds
only for a single-threaded process: any other in-process thread consuming
CPU during a measurement window inflates the recorded `cpu_ms` of that
regex. This matches all historical evidence:

| Evidence | Consistency |
|---|---|
| Standalone: pass in 1.73 s; module 13/13 | no concurrent in-process threads → deterministic |
| Full-suite runs: 3 of 4 passed, 1 failed (review run 1) | occasional intra-process thread activity during a window |
| Failure unrelated to R2.6.2 code (ReDoS test, gradle untouched) | mechanism is measurement-side, not extractor-side |

### 2.3 Mechanism experiment (`audit_output/h1/logs/fr3_mechanism_experiment*.txt`)

Measured the worst JS-relevant regex (`SHA1_USAGE`-family, true quiet-run
CPU **46.9 ms**) under controlled in-process thread contention:

| Contention | Worst measured cpu_ms | Over 250 ms budget |
|---|---|---|
| Quiet (no extra threads) | **46.9** | 0 |
| 1 busy in-process thread | **78.1** (+67%) | 0 |
| 8 busy in-process threads | **187.5** (**4.0× inflation**) | 0 |

**Conclusion:** the measurement inflates monotonically with in-process
thread CPU; the 4× inflation approaches the 250 ms budget. The exact
historical breach (a run where concurrent in-process threads pushed a
rule past 250 ms) is **plausible and consistent with the mechanism but
not reliably reproducible on demand** — the breach point is
environment- and scheduling-dependent.

### 2.4 Disposition per the mandate

> "If the issue cannot be reliably reproduced, document the evidence and
> recommend deferral rather than making speculative changes."

**DEFERRED.** No test or measurement change was made in H1. The incident
was not reliably reproducible; forcing a threshold change now would be
speculative.

**Recommended smallest reliable correction (for a future separately
approved change):** in `core/regex_budget.py::timed_finditer`, measure the
gate's CPU with **`time.thread_time()`** (per-thread CPU, Python 3.7+)
instead of `time.process_time()` — immune to in-process thread
contamination, hence genuinely deterministic under full-suite conditions;
the 250 ms security budget, the wall-clock `REGEX_TIMEOUT` telemetry, the
subprocess hard-guard and the static audit all remain exactly as they are.
**ReDoS protection would not be weakened** — the same budget applies to
the same regexes on the same input; only the contamination noise is
removed. Scope note for that future change: `timed_finditer` also feeds
scanner telemetry rows, so the change should be evaluated against any
telemetry consumers; it is a production-utility change, not a test-only
change, and therefore out of H1's documentation-only scope.

## 3. Regression validation (Phase 5) [all VERIFIED]

| Gate | Result |
|---|---|
| ReDoS targeted tests | **13 passed / 0 failed** (`6.51s`) |
| Gradle targeted tests | **35/35** |
| R2.6.2 oracle two-direction | reject pre-remediation payload **exit 1** / accept remediated **exit 0** (`h1_oracle_*.txt`) |
| Downstream constraint leakage | probe payload: 0 CDX gradle entries, 0 SPDX relationships; constraint edges unchanged (`UNRESOLVED / GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY`) |
| W1 expected-graph comparison | fresh post-H1 re-scan (`h1_w1_check.log`): **43/43 correct, 0 wrong/missing/invented** |
| npm byte-stability | double-run identical; **`67e638d8`** vs stored artifact ✓ |
| Full regression | **27 failed / 5,032 passed / 67 skipped (17:42)** |
| Failure identities | normalized diff vs baseline **EMPTY — 27/27 byte-identical** (`h1_failure_ids_norm.txt`, sha256 head `f62c7e25`) — the redos test passed in this full run (no flake event) |

## 4. Changed-file inventory

| Commit | File | Change |
|---|---|---|
| `3d1ec9ce1e290f65fc40a0b9a94145d16dc33fd0` | `analysis/lock_graph/gradle.py` | **+7/−3, `_parse_node` docstring lines only** — no executable logic |

No other file was modified. `core/regex_budget.py` and
`tests/test_redos_budget.py` were deliberately NOT changed (F-R3 deferral).

## 5. Remaining limitations

1. F-R3 remains open (deferred): the ReDoS budget gate's `process_time`
   measurement can be contaminated by concurrent in-process threads;
   mechanism proven, exact breach environment-dependent. Recommended fix:
   per-thread CPU measurement (§2.4) under a separate approval.
2. `REAL_GRADLE_EVIDENCE_NOT_ESTABLISHED` and all other standing
   disclosures unchanged.
3. The flake may recur sporadically in future full-suite runs; the
   identity-diff acceptance discipline (not aggregate counts) remains the
   arbiter.

## 6. Evidence index

| Artifact | Path |
|---|---|
| F-R3 mechanism experiments | `h1/logs/fr3_mechanism_experiment.txt`, `fr3_mechanism_experiment_multithread.txt` |
| Oracle two-direction | `h1/logs/h1_oracle_reject.txt` (exit 1), `h1_oracle_accept.txt` (exit 0) |
| Byte-stability + gradle determinism | `h1/logs/h1_byte_stability_w1.txt` |
| W1 post-H1 re-scan + comparison | `h1/logs/h1_w1_rescan.log`, `h1_w1_check.log` (43/43) |
| Full regression | `h1/logs/h1_full_regression.log` |
| Failure identities | `h1/logs/h1_failure_ids_norm.txt` (`f62c7e25`) |

**Stopping. `fix/h1-fr2-docstring` @ `3d1ec9c` is NOT merged; independent review and separate integration approval are awaited.**
