# B3-ID Phase B — Wave 1 Corrected-Tree Full Regression Report

**Task:** one authorized full-suite regression on the corrected Wave 1 tree (validation only — not Wave 1 acceptance, not a wave-implementation authorization).
**Date:** 2026-11-19
**Repository:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` — branch `feature/r2-multiecosystem-graph`, HEAD `0da0d80`

> Labels: **[V]** independently verified · **[I]** interpretation · **[U]** unresolved.

---

## 1. Authorization and initial repository state **[V]**

Owner authorization: one full pytest regression on the corrected tree using the approved frozen cache, direct exit-code capture, add-only evidence. Pre-execution verification found **no discrepancies**: HEAD `0da0d80`; staged empty; 8 tracked modifications (2 protected + 6 Wave-1 files); `tests/test_finding_identity_phase_b.py` untracked; `stash@{0}` intact; the corrected `tests/test_sarif_codeflows.py` re-confirmed (legacy block **BYTE-IDENTICAL** to `0da0d80`, focused test at line 131; recorded hash `b84d28a5a3924b123fb44ec454016ff253f836462f488041684ee93e1b025321`, 7,281 B). No stop condition triggered.

## 2. Contract, authorization, and pin hash verification **[V]**

| Anchor | sha256 | Status |
|---|---|---|
| Contract | `8feae8737f28a3d1f9ebe6bb784a9db8bbced84ff0593d36949161d78a905239` (92,556 B) | exact |
| Coding authorization record | `74f805181a917449e3f5df0a11cc8f98f9eece9d01add0e777a30f3cbfc5fd9a` (18,939 B) | exact |
| Frozen pin | `9d7aa22614ce1162ba402841e9d7d0f834dbfcf9cdbd72291991172c51682759` (122,555 B) | exact (PRE == POST, mtime 2026-11-09 unchanged) |
| Corrective closure report | `641a80c5…` (14,170 B) | unchanged |
| Independent verification report | `84f773e7…` (15,022 B) | unchanged |

## 3. Exact execution command and environment **[V]**

```
cd "D:\Data\Code test\R-SecOpsX_P0_AUDIT"
RSECOPSX_LIVE_FEEDS=0 PYTHONPATH="%TEMP%" B3ID_RUN_TAG=wave1corr python -m pytest -q -rf -rs -p b3id_pin_plugin > audit_output/b3id_phase_b_baseline/wave1corr_regression.log 2>&1
rc=$?
printf 'PYTEST_RC=%s\n' "$rc" > audit_output/b3id_phase_b_baseline/wave1corr_pytest_rc.txt
```

- Same working directory and configuration as the accepted frozen-pin baseline (repo root, approved TEMP pin plugin, offline configuration, memo cleared at process start).
- `B3ID_RUN_TAG=wave1corr` makes the plugin write a **new** proof file — the Wave-1 run's `pin_activation_proof_untagged.json` was preserved untouched (add-only).
- **Exit-code handling (per the task's rule):** pytest's native exit code was captured **immediately after pytest exited** (`rc=$?` on the next line, before any evidence-processing command) and written verbatim to `wave1corr_pytest_rc.txt`. Status separation: **pytest actual exit code = 1** (from the rc file); the wrapper/shell status of the background command (0) reflects only the final `printf`; no evidence-processing script ran before capture.

## 4. Start/end timestamps and duration **[V]**

| Field | Value |
|---|---|
| Start | 2026-11-19T16:08:23.11Z (pin-plugin activation proof, pid 16008) |
| End | 2026-11-19T16:27:27.77Z (log mtime) |
| Wall clock | ≈ 19 m 04 s |
| pytest duration | **1,142.46s (0:19:02)** |

## 5. Actual pytest exit code **[V]**

`wave1corr_pytest_rc.txt` (12 B, sha256 `115bd0de…`): **`PYTEST_RC=1`** — consistent with the suite summary (`3 failed`; pytest exits 1 when any test fails).

## 6. Complete test population and result counts **[V]**

| Metric | Value |
|---|---|
| Total collected | **5,320** |
| Passed | **5,242** |
| Failed | **3** |
| Skipped | **75** |
| Errors | 0 |

**Population arithmetic:** 5,320 = accepted baseline 5,299 + **exactly 21** (the 20 Wave-1 tests present in the prior regression + the 1 focused F-W1-1 tripwire test added by the corrective closure). Exact — no unexplained collection delta.

## 7. Full failure and skip details **[V]**

**Failures (3) — all historical, tracebacks in the retained log:**

| # | Node ID | Detail |
|---|---|---|
| 1 | `tests/test_corpus_replay.py::test_emitter_check_passes_on_committed_artifacts` | same STALE shape (`cve-2026-2950` lodash label vs cache) |
| 2 | `tests/test_supply_chain_trust_signals.py::test_package_release_date_still_counts_as_freshness` | same assertion |
| 3 | `tests/test_supply_chain_trust_signals.py::test_looks_recent_ignores_missing_and_advisory_dates` | same assertion |

**New failures: 0. Resolved historical failures: 0.**

**Skips: 75 across 56 nodes** — complete `-rs` identities in the retained log; **identity-exact vs the accepted `-rs` baseline (run 3) AND vs the prior Wave-1 regression** (zero new, zero gone, zero count deltas — programmatically diffed). The redos envelope (`test_fr3_s2_one_spinner_thread_envelope`) passed; its R-FR3-2 disclosure is retained.

## 8. Historical baseline comparison **[V]**

| Run | Failed | Passed | Skipped | Population | Duration |
|---|---|---|---|---|---|
| 2a — accepted run of record (frozen) | 3 | 5,222 | 74 | 5,299 | 957.24s |
| 2b — supplementary (frozen) | 4 | 5,221 | 74 | 5,299 | 1,040.42s |
| 3 — supplementary (frozen, `-rs`) | 3 | 5,221 | 75 | 5,299 | 1,064.43s |
| Prior Wave 1 regression (pre-correction tree, frozen) | 4 | 5,240 | 75 | 5,319 | 5,970.73s |
| **This run (corrected tree, frozen)** | **3** | **5,242** | **75** | **5,320** | **1,142.46s** |

- vs baseline 2a: Δpop +21 (21 new tests); failures = the same 3 historical identities; skips = run-3-exact set (+1 vs 2a = the ratified T119 class); passes Δ+20 fully accounted (+21 new − 1 t119-class P→S).
- vs prior Wave 1 run: the **only** deltas are (a) +1 test (the focused tripwire, passed) and (b) the walk test F→P. Every other identity matches.

## 9. T116/T119 reconciliation **[V]**

- **T116** (`test_t116_resource_limits.py::test_gate_cli_probes_all_enforcement_paths`): **passed** in this run (not in failures/skips); it executed as part of the complete-suite traversal per the ratified run-3 procedural deviation. Its ratified variance disclosure (one-shot watchdog class, micro-cause unresolved) is retained unchanged — not reclassified.
- **T119** (`test_t119_image_scan.py` skip node `:477`, the `test_live_docker_scan_of_own_image` class): **skipped** this run — member of the identity-exact skip set; the ratified environmental-variance disclosure (2a passed VERIFIED / 2b INFERRED / 3 skipped VERIFIED; docker-daemon micro-cause unresolved) is preserved with its documented limitations.

## 10. Single-walk test result and interpretation **[V/I/U]**

`tests/test_single_walk.py::test_walk_10k_file_tree_is_fast`: **PASSES in this run** — absent from the failure list and the skip list, with the population arithmetic confirming collection and pass. The prior Wave 1 run's 4.52s failure **did not recur**.

**Interpretation [I]:** this corroborates the transient-host-contention hypothesis for the prior failure — this run's duration (1,142.46s) also returned to the historical frozen band (957–1,064s), versus the prior run's 5,970.73s outlier. **This is corroboration, not proof**: a single recurrence-free run cannot establish the prior failure's cause, and the task's rule (no environmental labeling without evidence) is honored — **F-W1-2's classification remains UNRESOLVED with evidence-supported transient-contention hypothesis**, now with one corroborating data point. Threshold (3.0s) and implementation untouched. A disposition (close as transient with two-run evidence, or require the authorized single-test repeat) remains an owner decision.

## 11. Finding UID and SARIF consistency **[V]**

The identity/surface comparisons for the corrected tree were established in the corrective-closure task **on this exact tree state** and re-verified independently; their evidence remains current and unchanged (hashes re-verified this task):
- G1 (`wave1corr_gw11_g1_repeat_scan.json`, `3f61fa40…`): two-scan uid sequences identical (23/23, all `b3id1-`-format, unique).
- G3 (`wave1corr_gw11_g3_sarif_compare.json`, `1cab4b7d…`): 23/23 legacy `primaryLocationLineHash` values **byte-identical and ordered-equal** vs the accepted `09_sarif_snapshot.json`; additive `rsecopsxFindingUid/v1` on 23/23 results, each **equal to the payload `finding_uid`**.
- Standing sweep (`wave1corr_gw11_standing_uid_sweep.json`, `8f1adbb3…`): 17 artifacts / 513 findings / 0 uids (legacy class).
No baseline or standing artifact was modified; the comparisons were not re-executed (re-running would overwrite add-only evidence files). Deduplication/output consistency: the full suite (including the dedup-survivor, payload-parity, and deterministic-output test classes) passed within the 5,242 green — no dedup or output inconsistency surfaced. Expected additive Wave 1 changes (uid key, webhook field) are confined to the surfaces proven additive in the G3/T10 evidence; no unexpected difference appeared anywhere in this run.

## 12. Pin and protected-file integrity **[V]**

| Item | PRE | POST | Status |
|---|---|---|---|
| Frozen pin | `9d7aa226…` (proof + direct hash) | `9d7aa226…` (direct hash, mtime 2026-11-09) | **identical** |
| `data/.vuln_cache.json` | `ad35c9ce…` (mtime 14:26Z, pre-run) | `ad35c9ce…` (mtime 14:26Z — unchanged by the run) | **identical** |
| `SAST_OVERNIGHT_EXECUTION_REPORT.md` | `7b7f3738…` | `7b7f3738…` | **identical** |
| Activation proof | `pin_activation_proof_wave1corr.json` `998a1dbb…`: `RSECOPSX_LIVE_FEEDS=0`, `CACHE_FILE`→pin, memo cleared, pid 16008 | — | no live fallback, no cache writes |

## 13. Evidence file paths, sizes, SHA-256 **[V]**

| Artifact | sha256 | Size |
|---|---|---|
| `audit_output/b3id_phase_b_baseline/wave1corr_regression.log` (complete raw stdout+stderr) | `10ff156082da2f2a1bf411d40239e1416b85581597b571b6d95059fbef699771` | 16,216 B |
| `audit_output/b3id_phase_b_baseline/wave1corr_pytest_rc.txt` | `115bd0de5a00d7393af8a286e9ecedddbebb1e0425581ceeafb2251db5a2baef` | 12 B |
| `audit_output/b3id_phase_b_baseline_normalized/pin_activation_proof_wave1corr.json` | `998a1dbbdb0f56e78b90296f28b76bf0d79f5f8cc89c45633b0480b1e7731366` | 765 B |
| Prior evidence (unchanged): `wave1corr_fw11_red/green.log`, `wave1corr_gw11_*.json`, `wave1_regression.log`, `wave1_targeted_59.log`, `wave1_wider_134.log`, wrapper logs | per prior manifests | — |

All new evidence is add-only; no prior artifact was modified or deleted.

## 14. Final Git state **[V]**

HEAD `0da0d80` on `feature/r2-multiecosystem-graph`; staged empty; the same 8 tracked modifications; untracked set unchanged; `stash@{0}` intact; **no staging/commit/push/reset/clean/rebase/merge performed**; V11 never accessed.

## 15. Limitations and recommended next owner decision **[V/I]**

- The corrected tree has **no remaining unexplained regression evidence**: the only prior anomaly (single-walk 4.52s) did not recur, and duration returned to the historical band — corroboration, not proof (§10).
- **Recommended next owner decisions:** (1) the **Wave 1 re-gate verdict** — this report plus the corrective closure and its independent verification constitute the current-tree evidence; (2) the **F-W1-3 B8 ruling** (Interpretation A recommended; contract clarification wording staged in the corrective report §5 — not applied); (3) optionally close F-W1-2 as transient-with-corroboration or authorize the single-test repeat; (4) then Wave 2 continuation under the signed authorization's gate process.
- Wave 1 is **not declared accepted** by this report. Wave 2/3 remain on hold; Wave 4 remains unauthorized.
