# B3-ID Phase B — Wave 1 Final Re-Gate and Acceptance Preparation Report

**Task:** consolidate all Wave 1 corrective evidence, correct the duration-reporting discrepancy, reconcile every finding, and prepare the formal owner-facing re-gate decision package.
**Date:** 2026-11-19
**Repository:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` — branch `feature/r2-multiecosystem-graph`, HEAD `0da0d80`
**Boundary:** this report **recommends** a verdict; it does **not** declare Wave 1 accepted. All deliverables add-only; no source/test/contract/pin/standing-artifact modification; no test execution; no git operations.

> Labels: **[V]** independently verified · **[I]** interpretation/recommendation · **[U]** unresolved.

---

## 1. Executive decision summary

Wave 1's single blocking defect (F-W1-1) was corrected byte-identically to Phase A, demonstrated RED/GREEN, and independently verified. The corrected tree produced a clean full regression: **3 failed / 5,242 passed / 75 skipped / 0 errors, population 5,320 (= 5,299 + 21 exact), pytest exit code 1 (direct capture), 1,142.46s** — the only failures being the three documented historical baseline identities, and the prior single-walk anomaly **did not recur**. The one reporting error found since (the duration "returned to the frozen band" phrasing, actually **+7.3% above the frozen maximum**) is corrected in an add-only clarification. Every finding is dispositioned below; two owner decisions remain (F-W1-3 ruling; F-W1-2 disposition), neither of which alters code.

**Recommended verdict: ACCEPTED WITH DOCUMENTED LIMITATIONS** — subject to the owner's explicit approval and the two decisions in §8. The recommendation and its conditions are in §7.

## 2. Evidence inventory and SHA-256 references **[V]**

| # | Evidence | sha256 | Size | Role |
|---|---|---|---|---|
| 1 | `B3_ID_PHASE_B_WAVE_1_CORRECTIVE_CLOSURE_REPORT.md` | `641a80c5998a92339397e6b9ac74e6ce0727265d5c44566602febea1106ba227` | 14,170 B | F-W1-1 correction + focused test + F-W1-2 RCA + F-W1-3 record + G-W1-1 |
| 2 | `B3_ID_PHASE_B_WAVE_1_INDEPENDENT_VERIFICATION_REPORT.md` | `84f773e70cbbb91784e37ac17cb31865ea7f6c7dd122876a9c7bdfdfef872a5a` | 15,022 B | independent verification — verdict **VERIFIED** |
| 3 | `B3_ID_PHASE_B_WAVE_1_CORRECTED_TREE_FULL_REGRESSION_REPORT.md` | `6bb84da7b5b4643af5503a0a140590ba9d5bb5a83702c263b2f5da4db6b6c836` | 11,563 B | corrected-tree regression (duration statement clarified per §3) |
| 4 | `B3_ID_PHASE_B_WAVE_1_REGRESSION_REPORT_CLARIFICATION.md` | (this package; hashed at issuance) | — | duration clarification |
| 5 | Raw regression log `wave1corr_regression.log` | `10ff156082da2f2a1bf411d40239e1416b85581597b571b6d95059fbef699771` | 16,216 B | complete raw stdout+stderr |
| 6 | `wave1corr_pytest_rc.txt` | `115bd0de5a00d7393af8a286e9ecedddbebb1e0425581ceeafb2251db5a2baef` | 12 B | pytest actual exit code (`PYTEST_RC=1`) |
| 7 | `pin_activation_proof_wave1corr.json` | `998a1dbbdb0f56e78b90296f28b76bf0d79f5f8cc89c45633b0480b1e7731366` | 765 B | frozen-pin activation (start 16:08:23Z, pid 16008) |
| 8 | G-W1-1 trio (`wave1corr_gw11_g3_sarif_compare.json` / `…_g1_repeat_scan.json` / `…_standing_uid_sweep.json`) | `1cab4b7d…` / `3f61fa40…` / `8f1adbb3…` | 7,581 / 5,920 / 3,151 B | identity/surface evidence |
| 9 | RED/GREEN logs (`wave1corr_fw11_red.log` / `…_green.log`) | `57cde4eb…` / `5c60498e…` | 2,507 / 112 B | F-W1-1 demonstration |
| 10 | Prior gate reports (superseded + current) | `05d7b5c8…` / `c1f6f8ee…` | 29,302 / 31,564 B | preserved history |
| 11 | Anchors: contract / authorization / pin | `8feae873…` / `74f80518…cbfc5fd9a` / `9d7aa226…` | 92,556 / 18,939 / 122,555 B | verified unchanged |

All hashes re-verified at this task's start; no evidence regenerated or overwritten.

## 3. Corrected duration clarification **[V]**

The regression report's statement that the corrected-tree duration "returned to the historical frozen band (957–1,064s)" was **mathematically incorrect** — 1,142.46s is **+7.3% above** the previous frozen maximum (run 3, 1,064.43s). The add-only clarification (`B3_ID_PHASE_B_WAVE_1_REGRESSION_REPORT_CLARIFICATION.md`) quotes both affected sentences verbatim (§10 line 99, §15 line 135), provides the corrected comparison (vs 2a +19.4%, vs 2b +9.8%, vs run 3 **+7.3%**), and records the outlier comparison (5,970.73s = 5.23× this run; this run −80.9%). **No test result, identity, skip set, exit code, or classification changes.** The original report is preserved unchanged.

## 4. Finding dispositions

### F-W1-1 — CodeFlows legacy assertion regression — **CORRECTED AND INDEPENDENTLY VERIFIED — Recommendation: CLOSE** **[V]**
- Original nested loop restored **byte-identically to Phase A** (programmatic equality, 19-line block, zero diff lines in the legacy region; file diff vs `0da0d80` = +73/−0 pure addition).
- Legacy assertion region unchanged; no assertion deleted, weakened, skipped, or made conditional.
- Focused RED/GREEN tripwire demonstrated with directly captured exit codes (RED `DID NOT RAISE`, 1F/8P, rc=1 against the defective state; GREEN 9P, rc=0 against the correction).
- Corrected-tree full regression: the focused test **passed** within the suite green.
- Independently verified (verification report §2, verdict VERIFIED). **Recommendation: CLOSE.**

### G-W1-1 — Baseline and identity evidence — **VERIFIED — Recommendation: CLOSE WITH DOCUMENTED LIMITATION** **[V]**
- G3: **23/23 legacy `primaryLocationLineHash` values byte-identical and ordered-equal** vs the accepted `09_sarif_snapshot.json` (baseline column of the evidence JSON verified against the actual snapshot file).
- G1: repeat uid sequences **identical** (23/23, all `b3id1-`-format, unique); rows correspond **exactly** to the 09 fingerprint rows (normalized cross-artifact check).
- UID/payload agreement: additive `rsecopsxFindingUid/v1` == payload `finding_uid` on **23/23** results.
- Standing artifact sweep: **17 artifacts, 513 findings, zero uids** (legacy class; read-only).
- Documented limitation: the historical baseline procedure-5 artifact stored **counts+flag only** (no uid sequence), so the uid-level bridge to the accepted baseline runs through the byte-identical fingerprint rows; the full uid list is recorded from the corrected tree onward. **Recommendation: CLOSE WITH DOCUMENTED LIMITATION.**

### F-W1-2 — Single-walk performance anomaly — **UNRESOLVED, WITH CORROBORATING EVIDENCE — Recommendation: retain as an unresolved, non-blocking observation (if the owner accepts the available evidence)** **[V/I/U]**
- Prior failure: 4.52s vs the 3.0s wall threshold (retained log, line 123).
- Corrected-tree run: the test **passed**; suite duration fell from the 5,970.73s outlier to 1,142.46s.
- Wave-1 coupling **ruled out** (zero imports/calls between `core/file_index.py` and any Wave-1 module; test untouched since `c45e2b1`).
- Host-contention explanation **remains a hypothesis** — not proven; no during-run telemetry exists; per the governing rule the failure was never classified environmental.
- **Recommendation:** retain as an **unresolved, non-blocking observation** if the owner accepts the available evidence; **no definitive root-cause closure is claimed**. The optional single-test repeat remains available under separate authorization. No threshold or implementation change.

### F-W1-3 — B8 UID absence policy — **PENDING FORMAL OWNER RULING** **[V/I]**
Decision record (from the corrective closure, restated for the ruling):
- **Recommended policy (Interpretation A):** validate uid format **whenever a finding carries a uid** (`^b3id1-[0-9a-f]{32}$`; malformed flagged, never repaired); **preserve the documented absence/fall-through behavior** for legacy findings (§3.4); **preserve** the duplicate-uid (R-7) and SARIF/payload drift checks.
- **Residual risk explicitly disclosed:** a wholly uid-less NEW artifact passes format/duplicate checks vacuously (drift binds only when one side carries keys); mitigated by the sole-generator pipeline design and the Wave-2 G13/N1–N2 survival tests.
- **Proposed Tier-1 #6 clarification (for owner approval; NOT applied):** "uid format checked on every uid a finding **carries**; absent uid = fall-through per §3.4 (not a B8 violation); malformed flagged" — reconciling Tier-1 #6 with §3.4/§3.6 and the standing-artifact acceptance item (17 artifacts / 513 findings / 0 uids).
- The approved contract and B8 implementation are **unmodified**; the policy takes effect only on formal owner approval, with the contract amendment executed under separate authorization.

## 5. G-W1-1 disposition

See §4 (VERIFIED — CLOSE WITH DOCUMENTED LIMITATION). Evidence: the G-W1-1 trio (§2 item 8) plus the independent verification's cross-artifact checks.

## 6. Corrected-tree full regression reconciliation **[V]**

| Run | Failed | Passed | Skipped | Population | Duration |
|---|---|---|---|---|---|
| 2a — accepted run of record | 3 | 5,222 | 74 | 5,299 | 957.24s |
| 2b / 3 — supplementary | 4 / 3 | 5,221 / 5,221 | 74 / 75 | 5,299 | 1,040.42s / 1,064.43s |
| Prior Wave 1 (pre-correction) | 4 | 5,240 | 75 | 5,319 | 5,970.73s |
| **Corrected tree (this package)** | **3** | **5,242** | **75** | **5,320** | **1,142.46s** (+7.3% over frozen max — see §3) |

- Population **exact**: 5,299 + 21 (20 prior Wave-1 tests + the focused tripwire).
- Failures = **only** the 3 historical identities (`test_corpus_replay.py::test_emitter_check_passes_on_committed_artifacts`, `test_supply_chain_trust_signals.py::test_package_release_date_still_counts_as_freshness`, `…::test_looks_recent_ignores_missing_and_advisory_dates`) — same shapes as baseline.
- Skip set 75/56 nodes **identity-exact** vs run 3 and the prior Wave-1 run.
- Exit code 1 (direct capture), 0 errors.
- vs the prior Wave 1 run the only deltas: +1 test (tripwire, passed) and the walk test F→P.

## 7. Historical limitations, formal acceptance assessment, and recommendation **[V/I]**

**Assessment by dimension:**

| Dimension | State |
|---|---|
| Corrective source integrity | **PASS** — corrected file byte-verified (legacy block identical to Phase A; +73/−0 additive) |
| Independent verification | **VERIFIED** (all material closure claims re-derived from raw evidence) |
| Corrected-tree regression | **PASS** — 5,320 = +21 exact; 0 new failures; 0 errors |
| Historical failure reconciliation | **PASS** — 3 historical identities only, same shapes |
| Skip-set consistency | **PASS** — identity-exact vs run 3 and the prior run |
| T116/T119 historical dispositions | **PRESERVED** — T116 passed (ratified disclosure retained); T119 skipped (ratified class, limitations preserved) |
| Frozen-pin integrity | **PASS** — PRE==POST `9d7aa226…`; tagged proof; no live fallback; no cache writes |
| SARIF/UID consistency | **PASS** — G3 23/23 byte-identical + uid==payload 23/23; G1 repeat-identical |
| Protected-file integrity | **PASS** — cache, overnight report, pin, contract, authorization all hash-verified unchanged |
| Remaining limitations / decisions | F-W1-2 unresolved (non-blocking observation, owner-accepted); F-W1-3 ruling pending; duration-band wording corrected via clarification |

**Historical limitations carried forward (unchanged):** the 3 baseline failures remain documented open identities of the standing corpus (advisory-data drift class); T116/T119 ratified variances with unresolved micro-causes; N-6-closed skip identities; F-W1-2 unresolved observation; F-W1-3 pending ruling.

**Recommended verdict: ACCEPTED WITH DOCUMENTED LIMITATIONS**, conditional on the owner's explicit approval and subject to:
1. The owner accepting F-W1-2 as an unresolved, non-blocking observation (evidence as recorded; no root-cause closure claimed).
2. The owner's formal F-W1-3 ruling (Interpretation A recommended), with the contract clarification amendment executed — if approved — under separate authorization.

The verdict itself is **the owner's**; this package provides the auditable basis only.

## 8. Exact remaining owner decisions

1. **Wave 1 acceptance decision** — adopt or alter the recommended ACCEPTED WITH DOCUMENTED LIMITATIONS (or require further evidence).
2. **F-W1-3 ruling** — approve Interpretation A (recommended) or B; if A, authorize the Tier-1 #6 contract-clarification amendment under separate authorization.
3. **F-W1-2 disposition** — accept as unresolved non-blocking observation (recommended) or authorize the single-test repeat.
4. Thereafter: **Wave 2 continuation** under the signed coding authorization's gate process (separate explicit continuation decision).

## 9. Final Git state and protected-file integrity **[V]**

HEAD `0da0d80` on `feature/r2-multiecosystem-graph`; staged empty; 8 tracked modifications (2 protected + 6 Wave-1 files); untracked set unchanged; `stash@{0}` intact; no git operations performed in this task. Protected files hash-verified unchanged: `data/.vuln_cache.json` `ad35c9ce…`, `audit_output/SAST_OVERNIGHT_EXECUTION_REPORT.md` `7b7f3738…`, pin `9d7aa226…`, contract `8feae873…`, authorization `74f80518…cbfc5fd9a`. Ignored `reports/`, `quarantine/`, `backup/` untouched; V11 never accessed; all deliverables add-only.

## 10. Confirmation

No implementation wave was started: Wave 2, Wave 3, and Wave 4 remain untouched and on hold/unauthorized respectively. This package changes no code, no test, no contract, and no prior evidence.
