# B3-ID Phase B — Independent Verification of Wave 1 Corrective Closure

**Task:** independent verification of `audit_output/B3_ID_PHASE_B_WAVE_1_CORRECTIVE_CLOSURE_REPORT.md` (evidence-verification only; read-only; no test execution, no modification).
**Date:** 2026-11-19
**Repository:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` — branch `feature/r2-multiecosystem-graph`, HEAD `0da0d80`
**Method:** every material claim was re-derived from the actual source files and retained raw artifacts (git, retained logs, retained JSONs, the baseline snapshot, the standing artifacts themselves) — the closure report was NOT used as evidence for its own claims. Two in-memory verification scripts ran from `%TEMP%` (`wave1ver_fw11_check.py`, `wave1ver_gw11_check.py`); nothing in the repository was modified.

> Labels: **[V]** independently verified in this task · **[A]** agent-reported claim · **[I]** interpretation · **[U]** cannot be independently established from retained evidence.

---

## 1. Initial repository state and anchor verification **[V]**

| Item | Verified value | Matches closure report? |
|---|---|---|
| HEAD / branch | `0da0d80` on `feature/r2-multiecosystem-graph` (Phase A commit present) | yes |
| Staged / tracked mods / stash | empty / 8 (2 protected + 6 Wave-1) / `stash@{0}` intact | yes |
| Contract | `8feae8737f28a3d1f9ebe6bb784a9db8bbced84ff0593d36949161d78a905239` (92,556 B) | yes |
| Authorization record | `74f805181a917449e3f5df0a11cc8f98f9eece9d01add0e777a30f3cbfc5fd9a` (18,939 B) | yes |
| Frozen pin | `9d7aa22614ce1162ba402841e9d7d0f834dbfcf9cdbd72291991172c51682759` (122,555 B) | yes |
| Corrective closure report | `641a80c5998a92339397e6b9ac74e6ce0727265d5c44566602febea1106ba227` (14,170 B) | **exact match to the task-quoted anchor** |
| Prior gate report + superseded copy | `c1f6f8ee…` (31,564 B) / `05d7b5c8…` (29,302 B) | unchanged, preserved |

No anchor or state discrepancy — no stop condition triggered.

## 2. F-W1-1 — source and red/green evidence verification **[V]**

1. **Legacy block byte-identity:** the `test_codeflow_structure_is_sarif_2_1_0_shaped` function block extracted from the current file (lines 73–91, 19 lines) is **BYTE-IDENTICAL** to the block extracted from `git show 0da0d80:tests/test_sarif_codeflows.py` (lines 71–89, 19 lines) — programmatic equality, not eyeball. The original nested `threadFlows`/`locations` loop is restored.
2. **Diff shape:** `git diff --numstat` = **73 / 0** for this file — consistent with the reported additive-only change; the legacy block contributes **zero** diff lines. `import pytest` + banner + 4 additive tests account for all 73 insertions.
3. **Banner accuracy:** the corrected banner states the initial Wave-1 edit re-nested the loop, that it was restored byte-identically to `0da0d80`, and that the focused test pins every-threadFlow validation — each clause is true against the verified facts above.
4. **Focused test semantics** (starts line 131): calls the **legacy test function directly** (`test_codeflow_structure_is_sarif_2_1_0_shaped()` — not a re-implementation) under `pytest.raises(AssertionError)`; monkeypatches `reporting.sarif_export._code_flows`; fixture = **two threadFlows with distinguishable markers** (`"flow1-step"` / `"flow2-step"`); **flow-1 carries the planted structural defect** (`"uri": ""`, `"startLine": 0`); flow-2 is valid (`src/flow2.py`, line 2). All nine semantic checks verified programmatically.
5. **Demotion-sensitivity:** established empirically, not just argued — the retained RED log is the demoted-state execution (see below).
6. **No legacy assertion deleted/weakened/skipped/conditional:** follows from byte-identity (1) — the block contains no `skipif`, no conditionals, no removals.
7. **RED log** (`wave1corr_fw11_red.log`, `57cde4eb…`, 2,507 B): shows the focused test failing at `tests\test_sarif_codeflows.py:156` with `Failed: DID NOT RAISE <class 'AssertionError'>`, `1 failed, 8 passed in 0.22s`, final line `PYTEST_RC=1` — **matches the closure report exactly** (exit code captured directly, not via a wrapper).
8. **GREEN log** (`wave1corr_fw11_green.log`, `5c60498e…`, 112 B): `9 passed in 0.16s`, `PYTEST_RC=0` — matches.

## 3. G-W1-1 — G3, G1, and standing-artifact verification **[V]**

**G3 (`wave1corr_gw11_g3_sarif_compare.json`, `1cab4b7d…`, 7,581 B):**
- 23 compared rows; the JSON's **baseline column is byte-equal to the actual `09_sarif_snapshot.json` contents** (independently loaded) — the comparison was made against the real baseline, not a restatement.
- Recomputed from the raw columns: **ordered_equal = True**, **multiset_equal = True**, all 23 per-row match flags true; counts 23/23 and scan_rows 34/34 agree with the snapshot's own `result_count`/`scan_rows`.
- `rsecopsxFindingUid/v1` present on **23/23** current results and **equal to the payload `finding_uid` everywhere**.
- No unexplained result, omission, or extra row (counts + row-by-row table agree with the snapshot).

**G1 (`wave1corr_gw11_g1_repeat_scan.json`, `3f61fa40…`, 5,920 B):**
- `identical: true` across two scans; counts 23/23; the embedded baseline shape matches the actual `05_repeat_scan.json` (`{count_A: 23, count_B: 23, identical: true, procedure: 5}`).
- All 23 uids are well-formed (`b3id1-` + 32 hex, len 38) and **unique**.
- **Cross-artifact correspondence:** G1's (basename, line, rule) rows correspond **exactly** to the 23 `09_sarif_snapshot.json` fingerprint rows after normalization — two independently captured evidence files agree on the finding set.
- **Historical-baseline distinction:** the closure report correctly states the baseline artifact retained **counts+flag only** (verified — the file has exactly those four keys, no uid sequence), so current repeatability is NOT claimed as historical uid-level equivalence; the uid-level bridge runs through the fingerprint rows above. Accurately characterized. [V]

**Standing sweep (`wave1corr_gw11_standing_uid_sweep.json`, `8f1adbb3…`, 3,151 B):**
- Re-derived **from the artifacts themselves**: 17 `data/outputs/*/clean_report.json`, **513 findings, 0 carrying `finding_uid`** — identical to the sweep JSON including the per-artifact lists.
- 17 SARIF artifacts checked, **0 uid keys** total; every artifact consistently described as the pre-Phase-A legacy class.
- The sweep was read-only (no artifact rewritten; counts re-derived live match the retained JSON). Limitation [U]: pre-sweep hashes of the 17 standing artifacts were not captured, so "unmodified" rests on the read-only access pattern + live re-derivation, not on before/after hashes.

## 4. F-W1-2 — RCA evidence review **[V/I/U]**

- **4.52s failure and threshold:** verified in the retained regression log (`wave1_regression.log` line 123: `one walk of a 10k-file tree took 4.52s -- …`, against the 3.0s budget at `tests\test_single_walk.py:436`). [V]
- **Suite-wide inflation:** the same log's final line records `5970.73s (1:39:30)` (line 225). The baseline durations used as denominators **are independently verifiable in-repo**: `RECONCILIATION.md:58` and `00_STOP_INTER_RUN_DIFFERENCE.md:27` record 2a = 957.24s, 2b = 1,040.42s, run 3 = 1,064.43s → the reported 6.2× ratio recomputes exactly (5,970.73 / 957.24 = 6.24). [V] (Context: the anomalous live-cache run recorded 1:20:27 in `COMPARISON_vs_ANOMALOUS_RUN.md:8` — the suite demonstrably can exceed 1h under different conditions; the Wave-1 run was frozen-pin, so that precedent does not explain it. [I])
- **Zero causal coupling:** `core/file_index.py` imports only `fnmatch, hashlib, os, threading, dataclasses, pathlib, typing` — **no reporting/sarif/webhook/audit module**; `sarif.json`/`security_findings_webhook.json` appear solely as excluded-filename constants. The test file's last commit is `c45e2b1` (`t-0.2`) and it is not among the modified files. Wave-1 causation ruled out. [V]
- **Absence of historical per-test timings:** `grep durations` over the baseline `02_failure_summary.log` → **0 hits**; no baseline artifact carries per-test timing. The "no direct then-vs-now comparison possible" claim is supported. [V]
- **Disk space:** 15.1 GB free on the tmp drive — re-measured in this task, identical to the closure report's figure (consistent; the during-run state remains unknowable). [V for now-state; [U] for during-run]
- **Verified-vs-hypothesis distinction:** the closure report presents zero-coupling, shapes, durations, and the timing-absence as verified facts and explicitly labels the host-contention mechanism a hypothesis, classification **UNRESOLVED (class 5)**, with no threshold change and no "environmental" classification. **Accurate.** [V]

## 5. F-W1-3 — contract consistency review **[V/I]**

Contract text re-verified at source:
- Line 162 (§3.4): missing/None/empty uid → "fall through to `finding_id` (uuid5) — deterministic, no crash, no fabrication".
- Line 163 (§3.4): malformed → "treated as ABSENT (fall through); consumers must NOT 'repair'…; **malformed values are surfaced by the B8 extension gate** (§6, Tier-1 #6), not by consumer-side fixing".
- Line 175 (§3.6): "**Malformed uids are flagged by the B8 extension gate** with actionable diagnostics." — B8's named class is malformed only; missing is not named as a B8 class anywhere.
- Line 343 (Tier-1 #6): "uid format `^b3id1-[0-9a-f]{32}$` **on every finding**" alongside the acceptance item "**B8 clean on standing `data/outputs` artifacts**" — the two clauses are in tension exactly as the closure report states (standing artifacts carry 0 uids — verified in §3's sweep).
- §11.4 acceptance text (line 690) unchanged.

Assessment: the closure report's two interpretations faithfully map to these clauses; **Interpretation A's proposed clarification ("format checked on every uid a finding carries; absent = fall-through per §3.4; malformed flagged") resolves the Tier-1-#6-vs-§3.4/§3.6/standing-artifact tension without silently changing the contract** — it is presented as a *proposed* owner-approved amendment and the contract file is unmodified (hash verified). Recommendation to adopt A is an [I]; the decision remains the owner's. [V for the clause mapping; I for the recommendation]

## 6. Evidence hashes and sizes **[V]** (all match the closure report's manifest)

| Artifact | sha256 | Size | Match |
|---|---|---|---|
| `wave1corr_fw11_red.log` | `57cde4ebdb6939e1472ed553b0f806bde5401a38cda93e6585b4448d6c456b2c` | 2,507 B | ✓ |
| `wave1corr_fw11_green.log` | `5c60498e8994c82efd9ac45a75843f87a6b47d4b7f962c1dab6472ae2330ef54` | 112 B | ✓ |
| `wave1corr_gw11_g3_sarif_compare.json` | `1cab4b7dd766b977a077c2fcf3ef5d365e67194145e3f37ce48c727d09e3ff49` | 7,581 B | ✓ |
| `wave1corr_gw11_g1_repeat_scan.json` | `3f61fa4068eccc85b380315b9f88750d04f44e60aa8bed77cc8dcfc8b839dab8` | 5,920 B | ✓ |
| `wave1corr_gw11_standing_uid_sweep.json` | `8f1adbb38551e60f91bcd1461b1dba03dc140db639f042e2064400a3102f1d55` | 3,151 B | ✓ |
| Contract / auth / pin / prior reports | `8feae873…` / `74f80518…cbfc5fd9a` / `9d7aa226…` / `c1f6f8ee…` / `05d7b5c8…` | — | ✓ |
| Baseline refs used: `09_sarif_snapshot.json`, `05_repeat_scan.json`, `RECONCILIATION.md`, `00_STOP_INTER_RUN_DIFFERENCE.md`, `COMPARISON_vs_ANOMALOUS_RUN.md`, `02_failure_summary.log`, `wave1_regression.log` | (see normalized-dir manifest; wave1 log `9c0d4841…` 17,488 B) | — | ✓ |

## 7. Discrepancies, missing evidence, unsupported claims **[V/U]**

- **No discrepancy found.** Every material claim in the corrective closure report reproduced from raw evidence.
- **Non-material point-in-time items (disclosed, do not undermine conclusions):** (a) the 15.1 GB disk figure is a point-in-time measurement — re-measured identical in this task; (b) host telemetry *during* the Wave-1 regression is inherently unavailable — the contention mechanism for F-W1-2 therefore remains a hypothesis by construction.
- **Verification-scope limitation [U]:** the "current" column of the G3 comparison and the G1 uid sequences are retained outputs of the corrective-task scan; they were verified for internal consistency and against the true baseline snapshot, but re-executing the scan to regenerate them was out of scope for this read-only task (and would have produced fresh evidence, not verification of the retained kind).
- No supporting artifact was missing; none was recreated.

## 8. Verified facts vs agent-reported claims

- **Independently verified [V]:** everything in §2–§5 above, including byte-identity, red/green log contents + exit codes, G3-vs-baseline equality, G1 cross-artifact correspondence, sweep re-derivation (17/513/0), zero coupling, `c45e2b1`, 4.52s, 1:39:30, the 6.24× recomputed ratio, the absence of per-test timings, the contract clause texts, and all manifest hashes.
- **Agent-reported, plausible but not independently re-executable here [A/U]:** the F-W1-2 contention mechanism (hypothesis, correctly labeled); the during-run disk/host state.
- **Interpretations [I]:** Interpretation-A recommendation; the "suite can exceed 1h" contextual reading of the anomalous live-run duration.

## 9. Recommended owner decisions

1. Authorize the **fresh full-suite frozen-pin regression on the corrected tree** (the prior regression predates the F-W1-1 correction) — the gate decision should rest on current-tree evidence.
2. Optionally authorize the **F-W1-2 single-test repeat** (T116 precedent) to test the transient-contention hypothesis.
3. Rule on **F-W1-3** (Interpretation A recommended; contract clarification wording ready for approval).
4. Then issue the **Wave 1 re-gate verdict**; Wave 2/3 remain on hold; Wave 4 remains unauthorized.

## 10. Final Git state and no-modification confirmation **[V]**

At verification end: HEAD `0da0d80` on `feature/r2-multiecosystem-graph`; staged empty; the same 8 tracked modifications; `stash@{0}` intact; all re-inspected evidence hashes identical to the values recorded at task start (nothing regenerated or overwritten); no commit/push/reset/clean/rebase/merge; `tests/test_sarif_codeflows.py`, the contract, the authorization record, the pin, the standing artifacts, and all prior reports untouched. The only files created by this task are this report and two `%TEMP%` verification scripts (outside the repository).

---

## Final verdict

### **VERIFIED**

All material claims of `B3_ID_PHASE_B_WAVE_1_CORRECTIVE_CLOSURE_REPORT.md` are independently supported by the actual source files and retained raw evidence (byte-level legacy-block identity, retained RED/GREEN executions with direct exit codes, baseline-anchored G3 equality, cross-artifact G1 correspondence, live re-derived sweep, zero-coupling proof, in-repo baseline durations). The two point-in-time caveats above are inherent and were already disclosed as limitations by the closure report itself. **Wave 1 is not declared accepted** — the gate verdict remains an owner decision; Wave 2/3 on hold; Wave 4 unauthorized.
