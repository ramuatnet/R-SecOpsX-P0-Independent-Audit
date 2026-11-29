# F-1 INTER-RUN RECONCILIATION — normalized frozen-cache baseline

**Date:** 2026-11-19 · **Mode:** documentation of captured evidence. No reruns; runs 2a/2b preserved unaltered.
**Scope (owner §4):** actual counts; failure node identities; traceback evidence; pinned-cache identity; cache-source consistency; environmental/timing differences. **The runs are NOT reported as identical — they are not.**

## 1. Actual counts and failure identities (all three suite runs)

| Run | Command variant | Counts | Duration | Failure node identities |
|---|---|---|---|---|
| **2a** (run of record, provisional) | `pytest -q -rf -p b3id_pin_plugin` | **3 failed / 5,222 passed / 74 skipped** | 957.24 s | `test_corpus_replay.py::test_emitter_check_passes_on_committed_artifacts`; `test_supply_chain_trust_signals.py::test_package_release_date_still_counts_as_freshness`; `test_supply_chain_trust_signals.py::test_looks_recent_ignores_missing_and_advisory_dates` — **the three documented historical baseline identities** |
| **2b** (supplementary, preserved) | `pytest -q --tb=short -rf -p b3id_pin_plugin` | **4 failed / 5,221 passed / 74 skipped** | 1,040.42 s | the same three + **`test_t116_resource_limits.py::test_gate_cli_probes_all_enforcement_paths`** (see §3) |
| **3** (procedure 3, skip capture) | `pytest -q -rs -p b3id_pin_plugin` | **3 failed / 5,221 passed / 75 skipped** | 1,064.43 s | the same three documented identities (FAILURES tracebacks; T116 passed this run). Skip identities captured in `03_skip_identities.log` (56 SKIPPED entries totalling 75: `[6]` conftest Rust-core + `[15]` t14-span Rust-core + 54 singletons) |

Total population identical in all runs (5,299). Run 3's `-rs` artifact is the **first-ever skip-identity capture** (closes N-6 prospectively).

**Interpretation note (mandate compliance):** "Do not execute T116 again" was applied as declining the optional single-test repeat; run 3 is the approved *complete* suite skip-identity capture and traverses all tests (owner §5 forbids deselecting around failures). T116 passed in run 3 — its outcome falls under the owner-accepted variance identity (§3).

## 2. Traceback evidence

- 2a: full FAILURES tracebacks of the three documented identities in `02_failure_summary.log`.
- 2b: short tracebacks (`--tb=short`) in `02_failures_short_tb.log`, including the T116 gate-probe JSON excerpt (`cpu_probe` CHILD-DONE @10.1 s, `check_probe` rc=2).
- 3: FAILURES tracebacks of the three documented identities in `03_skip_identities.log` (skip identities in the `-rs` section).

## 3. T116 variance (owner-accepted, disclosure required)

`tests/test_t116_resource_limits.py::test_gate_cli_probes_all_enforcement_paths` failed **only in 2b**. Classification **PROBABLE environmental variance** (owner: "accepted for this capture with disclosure"), per `T116_ROOT_CAUSE_INVESTIGATION.md`:

- Source-based justification: `cpu_probe` arms a 1.0 s CPU budget with a 10 s hard cap whose comment pre-names the observed signature (`# hard cap: unenforced -> CHILD-DONE rc0`); Windows enforcement rests solely on a **one-shot best-effort `PyThreadState_SetAsyncExc`** injection with **no retry** and **no kernel backstop**; `check_probe` (cooperative path) passed in the same run.
- **Unresolved micro-cause:** whether the single injection failed to register or was delayed cannot be determined without executing the probe (not authorized).
- Same test passed in runs 2a and 3 (variance wavered), consistent with the classification.
- This variance is **not** silently absorbed: it is disclosed here, in `T116_ROOT_CAUSE_INVESTIGATION.md`, and in `FINAL_BASELINE_REPORT.md`, and it is NOT represented as a confirmed defect-free environmental condition.

## 4. Second named variance discovered in run 3 — **PENDING OWNER RATIFICATION**

Run 3's skip count is **75 vs 74** in 2a/2b (pass→skip flip). Identified exactly by execution-order diff of the progress strings (first divergence at mark 2,309: `.`→`s`) → the 15th skip in execution order:

**`tests/test_t119_image_scan.py::test_live_docker_scan_of_own_image` — skipped with `rsecopsx/api:0.1.0 not present locally`.**

- Mechanism (source): the test runs `docker image inspect rsecopsx/api:0.1.0` and skips on non-zero rc; its own docstring states *"Skips when docker or the image is absent (fresh clone / no daemon)"* — a **live-daemon probe whose outcome depends on host Docker daemon/image state**.
- Run 2a: **passed — verified** (execution-order progress diff, first divergence at mark 2,309). Run 2b: **passed — INFERRED** from the aggregate skip count (74) only; not independently verified at test-identity level (run 2b has no skip-identity list). Run 3: **skipped — verified** (`03_skip_identities.log`). → a Docker-daemon/image-state delta between runs (transient daemon unavailability or image state), **not** code, config, or advisory related (the gate test never consults advisory data). The exact environmental micro-cause remains **unresolved**.
- Exact micro-cause (daemon busy vs image state) not determinable post-hoc.
- **Status:** environmental-variance class parallel to T116, but **outside the T116-only approval** → explicitly flagged for owner ratification at formal baseline acceptance. Not absorbed silently; not counted as an unexplained failure identity (no failure identity appeared).

## 5. Pinned-cache identity and source consistency

| Run | Activation proof | Pin SHA-256 | Effective CACHE_FILE | `RSECOPSX_LIVE_FEEDS` |
|---|---|---|---|---|
| 2a | `pin_activation_proof_2a.json` | `9d7aa226…682759` | `tests/replay/vuln_cache_pinned.json` | 0 |
| 2b | `pin_activation_proof_2b.json` | `9d7aa226…682759` | `tests/replay/vuln_cache_pinned.json` | 0 |
| 3 | `pin_activation_proof_3.json` | `9d7aa226…682759` | `tests/replay/vuln_cache_pinned.json` | 0 |

**All runs consumed the identical pinned advisory state** (same immutable pin; transport air-gap active; cache memo cleared at activation). `04_integrity_PRE.txt` == `04_integrity_POST.txt` byte-for-byte: pin unchanged, `data/.vuln_cache.json` unchanged (no fallback, no writes), contract `8feae873…` unchanged, protected report unchanged.

## 6. Environmental / timing differences between runs

| Dimension | 2a | 2b | 3 |
|---|---|---|---|
| Total duration | 957.24 s | 1,040.42 s (+8.7 %) | 1,064.43 s (+11.2 %) |
| T116 outcome | pass | **fail (accepted variance §3)** | pass |
| t119 live-daemon probe | pass (verified) | pass (INFERRED — see §4 + correction note) | **skip (verified; variance §4, pending ratification)** |
| Advisory state | identical pin | identical pin | identical pin |
| Configuration | see below | see below | see below |

Configuration equivalence: same interpreter, cwd, frozen env, plugin, and pin; commands differ only in display flags (`-rf` vs `--tb=short -rf` vs `-rs`) and the run tag. No concurrent heavy jobs (serialization held). 2b/3 ran 8.7–11.2 % slower than 2a — environment load variance, consistent with the T116 timing classification.

## 7. Deviations from the approved procedure set

1. **Procedure 8 (cross-engine): PARTIAL — rust side host-unavailable.** `rust_engine.scan_directory` raises `RuntimeError: Rust engine extension not built` on this host (the same documented condition behind the 22+ Rust skip identities in the `-rs` capture; contract risk R-B7 pre-existing). The sast side was captured (23 uid rows); survivor comparison is **NOT ESTABLISHED on this host** (`08_cross_engine.json`). No build was attempted (unauthorized).
2. T116 executed as part of run 3's complete suite traversal (§1 note).
3. No other deviations. No source/test/script modifications; no cache writes; no network; no git operations.

## 8. Statement

The three runs are **not identical** and are not reported as such: counts differ (3/4/3 failures; 74/74/75 skips), one accepted-variance failure (T116, 2b only) and one pending-ratification skip flip (t119, run 3 only) are disclosed with their mechanisms and limits. All failure identities other than the accepted T116 variance are the three documented historical baseline identities in every run.

---

## Correction note (F-1) — 2026-11-19 (documentation-only, narrowly scoped)

Per the owner disposition of independent-review finding F-1: the t119 run-2b status is **INFERRED, not identity-level proven**. Corrected spans: the §4 bullet and the §6 table row.

**Original wording preserved verbatim (audit trail):**
- §4 bullet: "It passed in 2a and 2b and skipped in run 3 → a Docker-daemon/image-state delta between runs (transient daemon unavailability or image state), **not** code, config, or advisory related (the gate test never consults advisory data)."
- §6 table row: `| t119 live-daemon probe | pass | pass | **skip (variance §4, pending ratification)** |`

**Corrected status:** run 2a passed (verified — execution-order progress diff); run 3 skipped (verified — `03_skip_identities.log`); run 2b status inferred from the aggregate skip count only. The exact environmental micro-cause remains **unresolved**.

**Reported, not corrected (outside this correction's authorized scope):** the same imprecise "passed in 2a/2b" claim also appears in `FINAL_BASELINE_REPORT.md` §3.2.

**Status context:** the "pending ratification" labels were accurate at capture time; owner ratifications are recorded in `B3_ID_PHASE_B_NORMALIZED_BASELINE_ACCEPTANCE.md`.
