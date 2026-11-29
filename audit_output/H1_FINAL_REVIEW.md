# H1 Final Independent Review
## F-R2 Docstring Correction & F-R3 ReDoS Investigation · Read-Only · 2026-11-15

**Verdict: `ACCEPTED`.** F-R2 is **safe to integrate** (documentation-only, verified behavior-neutral). F-R3 is **adequately investigated and correctly deferred** — the root cause is established, the mechanism demonstrated, the incident itself is not reproducible from preserved evidence, and the proposed `thread_time()` correction is sound but deserves its own bounded task (with the blast-radius risks identified in §6). A positive verdict does not authorize integration.

Every section distinguishes **[VERIFIED]** (independently reproduced by this review) from **[INHERITED]** (delivery claim inspected).

---

## 1. Repository integrity [VERIFIED]

| Check | Result |
|---|---|
| Branch / HEAD | `fix/h1-fr2-docstring` @ `3d1ec9ce1e290f65fc40a0b9a94145d16dc33fd0` == expected |
| Parent | `04e4bdea6894b96f05249d49736b76b26cb31560` (direct) ✓ |
| Commit count | `git rev-list --count 04e4bde..HEAD` = **1** ✓ |
| Inventory | **exactly 1 file** (`analysis/lock_graph/gradle.py`, +7/−3) ✓ |
| Diff nature | docstring lines only — the `+`/`-` lines carry no executable code (verified by reading the full diff) |
| Target branch | `feature/r2-multiecosystem-graph` still at `04e4bde…` (untouched) ✓ |
| R1 tag | `c350b0711c277bf4a08f81c3081234d13f48cbae` ✓ |
| Worktree | `M data/.vuln_cache.json` (pre-existing runtime cache) + 6 untracked preserved ✓ |

## 2. F-R2 documentation review [VERIFIED]

The committed diff (read in full) changes only the `_parse_node` docstring; the new text states all four mandated points — `(c)` identifies a dependency constraint, not an in-use dependency; constraint-only entries are disclosed UNRESOLVED (`GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY`); they never independently create a VERIFIED edge or fingerprint; `(n)` continues per R2.6.1. Consistency with the module-level docstring confirmed (both now describe the R2.6.2 semantics identically). **No executable logic changed** — and behavior-neutrality confirmed by the test evidence in §5 (35/35 gradle, 13/13 ReDoS, oracle two-direction unchanged, byte-stability identical).

## 3. F-R3 timing analysis [VERIFIED]

| Question | Finding |
|---|---|
| 1. Does `time.process_time()` span all threads? | **Yes** — it returns the sum of system+user CPU time of the **whole process** (all threads). Measured sites: `core/regex_budget.py:838` (start) / `:842` (inline `timed_finditer` path), `:861` (guarded path), and `:1060/:1072/:1125` in `rule_finditer` (the FND-05 per-line budget path) — **three production measurement sites** |
| 2. Which thread executes the regex? | The calling thread (`timed_finditer` is synchronous; in the gate, the pytest main thread) |
| 3. Intended measurement | **Per-regex CPU** — both module and function docstrings say so ("CPU is the machine-independent **per-regex** cost and what the acceptance gate asserts on"). `process_time()` delivers process-wide CPU → **intent/implementation mismatch = the root cause** |
| 4. Can background threads inflate? | **Yes** — mechanism demonstrated (§5): quiet 46.9 ms → 78.1 ms (1 busy thread) → 187.5 ms (8 threads) for the same regex. Mechanistic nuance: `re`'s C match holds the GIL, but `finditer` interleaves many match calls with Python bytecode, so the interpreter's time-slicing lets a busy thread accrue CPU inside the measurement window; `process_time` counts it |
| 5. Spinner experiment correct? | **Yes** [VERIFIED by re-reading the saved logs]: `begin_scan`-isolated collector, the same 11 JS-relevant rules on the same deterministic 5 MB bundle, pure-Python spinner threads stopped+joined after measurement; the invariant is the **inflation** (monotonic in thread count), while the worst-rule identity shifts with scheduling (HARDCODED_CREDENTIAL_COMPARISON → GENERIC_API_KEY_PASSWORD → SHA1_USAGE) — consistent, disclosed |
| 6. Are 46.9 / 78.1 / 187.5 supported? | **Yes** — `h1/logs/fr3_mechanism_experiment.txt` and `fr3_mechanism_experiment_multithread.txt` record exactly those observations with the rule identities and over-budget counts |
| 7. Historical failure reproducible from preserved evidence? | **No** — the R2.6.2-review full run used `--tb=no`, so only the FAILED identity line exists; no assertion detail was preserved. **This review does not claim deterministic reproduction: only the mechanism is demonstrated; the incident is not** ✓ |

## 4. `thread_time()` correction assessment (Phase D — assessed, NOT implemented)

| Question | Assessment |
|---|---|
| Measures the regex-executing thread? | **Yes** — `time.thread_time()` returns per-thread CPU of the calling thread; `timed_finditer` is synchronous, so start/end occur on the same thread |
| Available/reliable? | Python **3.14.3** in this environment; `hasattr(time,'thread_time')` → **True** (Windows `GetThreadTimes` backing) ✓ |
| Subprocess hard-guard independent? | **Yes** — the guard's budget is enforced by the child worker (`_guarded_spans`); the parent-side `cpu` row for guard-path edges becomes per-thread coordination overhead, which is at least as faithful as the current process-wide figure; guard timeout semantics unchanged |
| Telemetry/audit fields meaningful? | Yes — `cpu_ms` becomes a **more accurate per-regex cost**; no consumer outside `regex_budget.py` and `test_redos_budget.py` reads `cpu_ms` (grep-verified) — low blast radius |
| 250 ms budget unchanged? | Yes — proposal leaves `DEFAULT_BUDGET_MS` untouched |
| Could it conceal CPU moved to another thread? | Only if regex work were executed on a *different* thread than the `timed_finditer` caller (an async/pool refactor inside the function) — **not the case today**; each call measures the thread that actually runs the regex. Any future threading refactor of the scanner would need to re-measure per worker thread (call sites are per-thread-correct by construction) |
| Risks requiring testing before implementation | (a) **Three call sites**, not one: `timed_finditer` (838/842), the guarded path (861), and `rule_finditer`'s per-line budget (1060/1072/1125 — **production scanner telemetry**); the fix must scope all sites consistently or justify differing semantics. (b) Confirm thread-time resolution on Windows is adequate for 50 ms line budgets (`LINE_BUDGET_MS`). (c) Re-run the ReDoS gate + any telemetry-consuming tests after the change. (d) The change is a **production-utility change**, not a test-only change — hence its own bounded task, exactly as the H1 report proposed |

## 5. Experiment evidence [VERIFIED]

Saved logs re-read and confirmed: quiet **46.9 ms**, 1-thread **78.1 ms**, 8-thread **187.5 ms** (`SHA1_USAGE`, true CPU 46.9 ms — 4.0× inflation, monotonic in thread count, approaching but not crossing the 250 ms budget in the synthetic setup). The exact historical breach is **environment-dependent and not reproducible from preserved evidence** — consistent with the H1 report's classification (mechanism demonstrated; incident not).

## 6. Regression verification [INDEPENDENTLY REPRODUCED]

`pytest tests/ -q --tb=short -rf` at `3d1ec9c` (`h1_review/logs/review_full_regression.log`): **27 failed / 5,032 passed / 67 skipped (20:27)** — expected values met exactly. Failure-identity diff vs baseline: **EMPTY — 27/27 byte-identical** (`review_failure_ids_norm.txt`, sha256 head `f62c7e25`). **The redos test passed** in this full run (no flake event; zero failure lines for it). Additional gates this review: ReDoS + Gradle modules combined **48 passed**; oracle two-direction **exit 1 / exit 0** (`review_oracle_*.txt`); downstream/W1 payload re-inspection clean (0 constraint edges in the `(c)`-free W1 tree; CDX/SPDX clean; npm **`67e638d8`**; gradle deterministic — `review_downstream_w1_byte.txt`).

## 7. Findings register

| ID | Finding | Severity | Disposition |
|---|---|---|---|
| — | No new defects found in the H1 change | — | — |
| F-R2 | CLOSED by `3d1ec9c` (docstring corrected, verified consistent) | Low | Closed (pending integration of the commit) |
| F-R3 | Root cause established (process-wide CPU measurement); mechanism demonstrated; **deferred** per mandate; minimal correction (`thread_time`, all three call sites) specified with risks (§4) | Low | Open — adequately investigated; separate bounded task recommended |
| F-R5 (carried) | `REAL_GRADLE_EVIDENCE_NOT_ESTABLISHED` + other programme disclosures unchanged | Medium (evidence, accepted) | Open |

## 8. Verdict and integration recommendation

- **H1 as delivered: `ACCEPTED`** — the docstring-only change is correct, behavior-neutral (proven), and fully consistent with the R2.6.2 implementation; the F-R3 investigation meets the mandate's bar (mechanism demonstrated, incident honestly declared non-reproducible, no speculative fix).
- **F-R2 safe to integrate: YES** — fast-forward of `3d1ec9c` into `feature/r2-multiecosystem-graph` @ `04e4bde` is trivially safe (1 file, docstring-only, all gates green).
- **F-R3 adequately investigated: YES** — deferral is the correct disposition; do not implement a fix without reproducing a real breach or adopting the `thread_time` change as its own reviewed task.
- **`thread_time()` follow-up: YES — deserves a separate bounded task** covering all three measurement sites (including the production `rule_finditer` per-line path) with the §4 risk tests.
- The positive verdict does NOT authorize integration.

## 9. Evidence index

| Evidence | Path / command | Result |
|---|---|---|
| Integrity | git inspections (§1) | all refs verified |
| F-R2 diff | `git diff 04e4bde 3d1ec9c` (read in full) | docstring-only |
| Timing sites | `core/regex_budget.py:838/842/861/1060/1072/1125` | three functions use process-wide CPU |
| cpu_ms consumers | grep across tests/reporting/scanner/core | none outside the gate + budget module |
| Experiments | `h1/logs/fr3_mechanism_experiment*.txt` | 46.9 / 78.1 / 187.5 confirmed |
| Oracle two-direction | `h1_review/logs/review_oracle_reject.txt` (exit 1), `review_oracle_accept.txt` (exit 0) | reproduced |
| Full regression | `h1_review/logs/review_full_regression.log` | 27/5,032/67 |
| Identity diff | `h1_review/logs/review_failure_ids_norm.txt` | 27/27 identical (`f62c7e25`) |
| Downstream/W1/byte-stability | `h1_review/logs/review_downstream_w1_byte.txt` | clean; `67e638d8` |

### Completion confirmation

Review file exists ✓ · findings evidence-referenced ✓ · working tree unchanged by this review (only the pre-existing runtime cache) ✓ · all commits/branches/tags intact ✓.

**Stopping. `fix/h1-fr2-docstring` is NOT integrated and NOT pushed; the F-R3 follow-up, R3, and production integration await explicit approval.**
