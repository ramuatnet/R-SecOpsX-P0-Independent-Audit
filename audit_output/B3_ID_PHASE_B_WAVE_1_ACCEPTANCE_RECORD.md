# B3-ID Phase B — Wave 1 Formal Acceptance Record

**Date:** 2026-11-19
**Authorizing instrument:** `19novtask.md` PART A (items #1–#6), executed autonomously per PART D W0.
**Repository:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` — branch `feature/r2-multiecosystem-graph`, HEAD `0da0d80`
**Nature:** documentation-only acceptance record. No source/test modification, no regression re-run (W0 prohibition honored), no commit/push. Add-only deliverable.
**Verdict recorded:** **`ACCEPTED WITH DOCUMENTED LIMITATIONS`** — the owner's Wave 1 acceptance decision (PART A #1), based on the completed corrective closure, independent verification, and corrected-tree regression evidence.

---

## 1. W0-01 — Owner's Wave 1 acceptance decision

The owner accepts Wave 1 (machine-readable identity surfaces: SARIF `rsecopsxFindingUid/v1` additive key, webhook `finding_uid` projection + schema v1→v2, AUD-S03 B8 extension, disclosed T10 flip, additive codeFlows test assertions) as **`ACCEPTED WITH DOCUMENTED LIMITATIONS`**, based on:

| Evidence leg | Artifact | Verdict carried |
|---|---|---|
| Corrective closure (F-W1-1 correction + RED/GREEN; F-W1-2 RCA; F-W1-3 record; G-W1-1 evidence) | `B3_ID_PHASE_B_WAVE_1_CORRECTIVE_CLOSURE_REPORT.md` (`641a80c5…`) | — |
| Independent verification of the closure | `B3_ID_PHASE_B_WAVE_1_INDEPENDENT_VERIFICATION_REPORT.md` (`84f773e7…`) | **VERIFIED** |
| Corrected-tree full frozen-pin regression | `B3_ID_PHASE_B_WAVE_1_CORRECTED_TREE_FULL_REGRESSION_REPORT.md` (`6bb84da7…`) + raw `wave1corr_regression.log` (`10ff1560…`) + `wave1corr_pytest_rc.txt` (`115bd0de…`) | 3 failed / 5,242 passed / 75 skipped / 0 errors, population 5,320 (= 5,299 + 21 exact), **pytest exit code 1** (direct capture; the 3 failures are the documented historical baseline identities), 1,142.46 s |
| Duration clarification | `B3_ID_PHASE_B_WAVE_1_REGRESSION_REPORT_CLARIFICATION.md` | +7.3 % vs frozen max (see §6) |
| Consolidated re-gate package | `B3_ID_PHASE_B_WAVE_1_FINAL_REGATE_REPORT.md` | recommended ACCEPTED WITH DOCUMENTED LIMITATIONS |
| Prior gate report (final issuance) | `B3_ID_PHASE_B_WAVE_1_GATE_REPORT.md` (+ superseded `…_superseded_05d7b5c8.md` preserved) | C. REVIEW REQUIRED — superseded by the corrective chain and by this acceptance |

No full Wave 1 regression is repeated (W0 instruction; the corrected-tree regression of record stands).

## 2. W0-02 — F-W1-1: CLOSED

**Finding:** the initial Wave-1 edit de-indented the legacy 7-line location-validation block of `tests/test_sarif_codeflows.py::test_codeflow_structure_is_sarif_2_1_0_shaped` (`for tfl` demoted 12→8 spaces out of `for tf`), semantically weakening the legacy structural test (contract §6.1 #9 / §7.2 "legacy asserts byte-unchanged" breach).

**Closure basis (all independently verified):**
1. The legacy block was restored **byte-identically to its `0da0d80` form** (programmatic 19-line block equality; file diff vs `0da0d80` is +73/−0 pure addition; the legacy region contributes zero diff lines).
2. The false banner was replaced with a truthful correction note.
3. Focused tripwire `test_multi_threadflow_codeflow_fully_validated` demonstrated RED against the defective state (`1 failed, 8 passed`, `DID NOT RAISE`, rc=1 — `wave1corr_fw11_red.log`) and GREEN against the correction (`9 passed`, rc=0 — `wave1corr_fw11_green.log`), exit codes captured directly.
4. Independent verification verdict **VERIFIED** (byte-level identity re-derived, not asserted).
5. The focused test passed inside the corrected-tree full regression.

**Status: CLOSED** (owner decision PART A #2). The defect event remains disclosed history in the file's correction banner and in the gate-report chain.

## 3. W0-03 — G-W1-1: CLOSED WITH DOCUMENTED HISTORICAL-BASELINE LIMITATION

**Finding:** standing-corpus G1/G3 comparisons against the accepted baseline artifacts had not been executed at the first gate (coverage gap).

**Closure basis:** the corrective closure executed them on the corrected tree with the baseline's own parameters:
- G3 vs `09_sarif_snapshot.json`: 23/23 legacy `primaryLocationLineHash` values byte-identical, ordered-equal, multiset-equal; additive uid key present on 23/23 and equal to the payload `finding_uid` everywhere (`wave1corr_gw11_g3_sarif_compare.json`, baseline column independently confirmed byte-equal to the snapshot).
- G1 vs `05_repeat_scan.json` shape: repeat scans identical 23/23 (`wave1corr_gw11_g1_repeat_scan.json`).
- Standing-artifact sweep: 17 artifacts, 513 findings, 0 uids — legacy class, read-only (`wave1corr_gw11_standing_uid_sweep.json`).

**Documented limitation (permanent, per the owner's closure-with-limitation decision):** the historical baseline procedure-5 artifact stored counts+flag only (no uid sequence), so the uid-level bridge to the accepted baseline runs through the byte-identical 23-row fingerprint comparison; the full uid list is recorded from the corrected tree onward. Future baseline uid-level comparisons use the corrected-tree records.

**Status: CLOSED WITH DOCUMENTED LIMITATION** (owner decision PART A #3).

## 4. W0-04 — F-W1-2: RETAINED as unresolved, non-blocking performance observation

**Finding:** `tests/test_single_walk.py::test_walk_10k_file_tree_is_fast` failed once at 4.52 s vs the 3.0 s wall budget in the pre-correction Wave-1 regression; it did not recur in the corrected-tree run (which also normalized 5,970.73 s → 1,142.46 s). Wave-1 causal coupling ruled out (zero imports/calls between `core/file_index.py` and any Wave-1 module; test untouched since `c45e2b1`). Root cause **not established** (host-contention hypothesis unproven; no during-run telemetry).

**Owner disposition (PART A #4):** retained as an **unresolved, non-blocking performance observation**. The performance test is **not repeated** under this authorization. No threshold change, no test change, no environmental classification on timing alone. Carried in the final acceptance report's known limitations.

## 5. W0-05 — F-W1-3: Interpretation A approved (B8 UID-absence policy)

The owner approves **Interpretation A**:
1. UID format is validated **whenever a finding carries a UID** (`^b3id1-[0-9a-f]{32}$`); malformed UIDs are flagged by B8 (AUD-S03), never repaired consumer-side.
2. **Absence/fall-through behavior for legacy (UID-less) findings is preserved** — a missing uid follows §3.4 fall-through and is not a B8 violation.
3. Duplicate-UID detection (R-7) and SARIF↔payload drift checks remain mandatory.
4. **Residual risk documented:** a wholly UID-less *new* artifact passes format/duplicate checks vacuously (drift binds only when one side carries keys); mitigated by the sole-generator pipeline design (uid minted only at `core/analyzer.py:1192`) and Wave-2 G13/N1–N2c survival tests, which pin uid preservation at all four normalize sites.

This matches the already-implemented AUD-S03 semantics (17 standing artifacts / 513 findings / 0 uids remain B8-clean). The corresponding Tier-1 #6 contract clarification is executed under W1 (separately authorized by PART A #6).

## 6. W0-06 — Duration clarification (correctly preserved)

The corrected-tree regression duration **1,142.46 seconds is approximately 7.3 % above the previous maximum of 1,064.43 seconds** (run 3). It did **not** "return to the frozen band (957–1,064 s)" — the original regression report's phrasing was corrected by the add-only clarification (`B3_ID_PHASE_B_WAVE_1_REGRESSION_REPORT_CLARIFICATION.md`: vs 2a +19.4 %, vs 2b +9.8 %, vs run 3 **+7.3 %**; outlier comparison 5,970.73 s = 5.23× this run). This record preserves the corrected comparison; no test result, identity, skip set, exit code, or classification is affected.

## 7. W0-07 — Final Wave 1 acceptance statement

**Wave 1 is formally accepted as `ACCEPTED WITH DOCUMENTED LIMITATIONS`** as of 2026-11-19, with these limitations carried forward into the Phase B final acceptance report:

| # | Limitation | Status |
|---|---|---|
| 1 | F-W1-2 single-walk timing anomaly unresolved (non-blocking observation; not re-run) | retained |
| 2 | G-W1-1 historical baseline uid-list absence (bridge via fingerprint rows) | documented |
| 3 | 3 historical baseline failure identities (advisory-data drift class) | retained (baseline open identities) |
| 4 | T116/T119 ratified variances with unresolved micro-causes | disclosures preserved |
| 5 | Historical uuid5 relationship RESOLUTION (§4.3 property 3) | OPEN by contract; no resolver authorized |
| 6 | Webhook schema string v1→v2 transition | contract-mandated disclosure |
| 7 | B8 residual risk: wholly UID-less new artifact passes format/dupe checks vacuously | documented (Interpretation A §5) |
| 8 | F-W1-5 quotation-erratum and F-W1-6 exit-code-capture deviations (historical gate process) | resolved/disclosed; current tasks capture exit codes directly |

**Consequences:** Waves 2 and 3 proceed under the standing coding authorization ("Waves 1–3") and the 19novtask PART A #7 continuation approval. Wave 4 (VEX) remains excluded and is NOT started.

## 8. Integrity of this record

- No file listed above was modified by this task; all prior evidence remains at its recorded hashes (re-verified at session start, this journal).
- This record is add-only; the acceptance verdict it records is the owner's, exercised through `19novtask.md` PART A.
- Anchors at acceptance: contract `8feae873…905239`, coding authorization `74f80518…cbfc5fd9a`, frozen pin `9d7aa226…682759`, HEAD `0da0d80`.
