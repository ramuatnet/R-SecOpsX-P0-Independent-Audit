# B3-ID Phase B — Waves 1–3 Final Acceptance Report

**Date:** 2026-11-19
**Authorizing instruments:** `B3_ID_PHASE_B_IMPLEMENTATION_CONTRACT.md` Rev.2 (sha256 `8feae8737f28a3d1f9ebe6bb784a9db8bbced84ff0593d36949161d78a905239`) + Rev.3 amendment (`8216ee96e4b42acd4ba9d22532965c8f9ec8c2c4f90fe9fdc5b12d38368ab56d`); coding authorization record (`74f805181a917449e3f5df0a11cc8f98f9eece9d01add0e777a30f3cbfc5fd9a`, signed "Waves 1–3"); `19novtask.md` PART A (autonomous execution authorization: Wave 1 acceptance + closure decisions + Waves 2–3 continuation).
**Repository:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` — branch `feature/r2-multiecosystem-graph`, HEAD `0da0d80` (all Wave 1–3 work is uncommitted working-tree state, preserved locally per PART B; no commit/push performed).
**Execution:** autonomous overnight session 2026-11-19T16:46Z → 17:47Z; journal `AUTONOMOUS_OVERNIGHT_EXECUTION_LOG.md`; register `tasks.md`.

---

## 1. Executive summary

Wave 1 was formally accepted (**`ACCEPTED WITH DOCUMENTED LIMITATIONS`**, owner PART A #1; acceptance record `B3_ID_PHASE_B_WAVE_1_ACCEPTANCE_RECORD.md`). The controlled Tier-1 #6 contract clarification was executed as a versioned Rev.3 amendment with a mechanical 3-hunk diff proof and change record. Wave 2 (preference/propagation chains, R-6 evidence linkage, R-7 duplicate policy, per-consumer + normalization gates) and Wave 3 (Excel `Stable ID` column; PDF column deferred with disclosure) were implemented with all legacy fallbacks retained byte-verbatim and zero changes to frozen files. Cross-wave integration tests pin uid flow from generation through every approved consumer.

Full frozen-pin regression on the final tree: **3 failed / 5,288 passed / 75 skipped / 0 errors — population 5,366, pytest exit code 1 (direct capture), 866.30 s**. All three failures are the documented historical baseline identities; **zero new failures**; the F-W1-2 walk test passed.

**Final verdict: `ACCEPTED WITH DOCUMENTED LIMITATIONS`** — Waves 1–3 meet the contract's acceptance criteria (§12).

## 2. Wave 1 acceptance record

See `B3_ID_PHASE_B_WAVE_1_ACCEPTANCE_RECORD.md`: §2 F-W1-1 CLOSED (correction verified byte-identical + RED/GREEN tripwire + independent verification VERIFIED); §3 G-W1-1 CLOSED WITH DOCUMENTED LIMITATION (baseline uid-list absence; bridge via byte-identical fingerprint/survivor rows); §4 F-W1-2 retained as unresolved non-blocking observation (performance test NOT re-run, per owner instruction); §5 F-W1-3 Interpretation A approved; §6 duration clarification preserved (1,142.46 s ≈ **+7.3 %** above the 1,064.43 s previous maximum — not "returned to band"); §7 limitations carried forward. No Wave-1 regression was repeated (W0 instruction).

## 3. Contract amendment and hashes

| Artifact | sha256 | Size | Role |
|---|---|---|---|
| Rev.2 contract (immutable historical evidence) | `8feae8737f28a3d1f9ebe6bb784a9db8bbced84ff0593d36949161d78a905239` | 92,556 B | approved anchor; hash re-verified byte-identical after all amendment work |
| **Rev.3 amended contract** | `8216ee96e4b42acd4ba9d22532965c8f9ec8c2c4f90fe9fdc5b12d38368ab56d` | 98,533 B | operative contract for Wave 2/3 execution |
| Coding authorization record | `74f805181a917449e3f5df0a11cc8f98f9eece9d01add0e777a30f3cbfc5fd9a` | 18,939 B | signed "Waves 1–3"; Wave 4 excluded |
| Frozen pin | `9d7aa22614ce1162ba402841e9d7d0f834dbfcf9cdbd72291991172c51682759` | 122,555 B | unchanged PRE/POST (§10) |

Amendment mechanics (W1-01..W1-06): byte-copy of Rev.2 + exactly three changes — (1) Rev.3 marker line, (2) the single §6.1 #6 UID-validation cell clarification (Interpretation A: format checked on every uid a finding carries; absent uid = §3.4 fall-through, not a B8 violation; malformed flagged, never repaired; duplicates + SARIF/payload drift remain mandatory; residual UID-less-new-artifact risk documented), (3) appended §17 amendment record (change record with both hashes, cross-check matrix vs §3.4/§3.6/§6/standing-artifact acceptance, no-unrelated-change verification). `git diff --no-index` proof: exactly 3 hunks / 60 insertions / 1 deletion. No security control weakened.

## 4. Wave 2 implementation summary

**Production (12 sites in 10 files) — uid-preferred prepends; legacy tails byte-verbatim:**

| File (contract ref) | Change |
|---|---|
| `reporting/triage_spa.py` (§6.1 #2) | Python chain `finding_uid → finding_id → fingerprint → composite`; JS mirror `f.finding_uid \|\| f.finding_id \|\| f.fingerprint \|\| composite` |
| `scanner/changed_line_security.py` (§6.2 #2) | `finding_uid or finding_id or id or ""` |
| `scanner/security_test_generator.py` (§6.2 #3) | `finding_uid or finding_id or id or FINDING_{i+1:06d}` (positional retained) |
| `scanner/fix_patch_intelligence.py` (§6.2 #4) | `_deterministic_finding_id` prepends uid; content-derived fallback kept |
| `core/attack_graph.py` (§6.2 #5) | both path builders: `finding_uid or finding_id or id or ""` |
| `reporting/attack_path_view.py` (§6.2 #6) | `finding_uid or finding_id or id or ""` |
| `scanner/change_intelligence.py` (§6.1 #7) | composed chain `finding_uid → finding_id → id → rule_id → key → UNIDENTIFIED_FINDING_%06d` (§3.3 order, owner-confirmed in 19novtask W2 item 6; C-3 nuance disclosed; positional byte-verbatim) |
| `core/evidence_adapter.py` (§6.2 #9, R-6) | `_first_nonempty(finding_uid, finding_id, id, fingerprint)` |
| `accuracy/layer.py` (§6.2 #10) | audit `fid` chain uid-first; DUPLICATE verdict semantics unchanged (keyed file+line+rule) |
| `scanner/pr_review_integration.py` (§6.2 #1) | `finding_uid or finding_id or "UNIDENTIFIED_FINDING"` |

Read-only includes per contract (no source change; test coverage only): `core/v11_intelligence.py`, `analysis/dast/correlate.py`, `core/finding_model.py` (uuid5 generator frozen), `core/evidence_schema.py` (no schema redefinition).

**R-6 linkage-test updates (§4.4, strengthening-only, uuid5 compatibility retained verbatim in all four):** `test_v11_finding_identity_evidence_linkage_v6.py` (+uid-preferred case; script rc 0), `test_v11_evidence_normalization_integration_v1.py` (new `test_normalization_attaches_uid_preferred_evidence`; existing test untouched), `test_v11_llm01_end_to_end_persistence_audit_v3.py` ([PASS] criterion uid-preferred; [REVIEW] retained), `test_v11_real_llm_finding_traceability.py` (+uid-preferred block; `assert related == fid` loop retained). R6-T1..T6 all green. Historical uuid5 relationship RESOLUTION remains OPEN per §4.3 (no resolver authorized; value preservation proven).

**R-7 duplicate policy (§5):** detection exercised by R7-T1..T5 — same-file / cross-file / cross-rule duplicates flagged by AUD-S03 with both findings preserved; repeat-scan stability and single-finding occurrence multiplicity NOT flagged; full-gate reject test pins payload-level duplicate = failed acceptance.

**Wave 2 gates (§11):** G1 (repeat identity + perturbation + baseline uid bridge), G2 (10-consumer matrix with exact fallback values + C-3 five cases), G4 (group_key golden), G5 (uid≠group_key separation + dedup invariance), G7 (T6 ordinal semantics), G9 (UNRULED token + sha256("") digest, token-level pin), G10 (legacy golden formulas), G12 (dedup survivors byte-identical vs accepted baseline), G13 (N1–N7 + N2b/N2c/N7b — all four real normalize sites, including the real `main.py` `_apply_iac_metadata` and `_final_report_integrity_pass` flows). G6 verified by repository grep (no rename-matching code). Instrument evidence in `audit_output/b3id_phase_b_waves23/`: `w2_dedup_survivors.json` (23/23 byte-identical to the accepted baseline, uids included), `w2_uidlist.json` + `w2_uidlist_runB.json` (repeat-identical; uid multiset == accepted baseline), `w2_parity.json` (findings==grouped, multiset equal, severity-sorted).

## 5. Wave 3 implementation summary

- `reporting/excel_report.py` `_findings`: **`Stable ID` column appended** — header + row value `f.get("finding_uid") or ""` (honest blank for legacy rows, never fabricated), appended LAST so the styled column indices (j==5 Severity, j==20 Confidence, j∈{21,22}) are untouched; explicit width for the new column without extending the legacy widths list; positional `#`, row order and parity counts unchanged (tests pin all three).
- `reporting/pdf_report.py` (§6.1 #8): **DEFERRED WITH DISCLOSURE** — the contract marks the identity column explicitly optional ("may be deferred again — explicitly optional"); no PDF change of any kind was made.
- Wave 4 (`reporting/vex_export.py`): **NOT STARTED** — file confirmed byte-untouched (frozen-file diff empty).

## 6. Requirement traceability (requirement → code → test)

| Contract requirement | Implementation location | Test node IDs (all green) |
|---|---|---|
| §6.1 #2 triage uid-first (PY+JS) | `reporting/triage_spa.py` `_row` + JS string | `test_g2_triage_spa_python_chain`, `test_g2_triage_spa_js_mirror_chain_order`, integration flow test (INT-01; `test_w4_` node prefix) |
| §6.1 #7 change_intelligence composed chain (C-3) | `scanner/change_intelligence.py::_finding_id` | `test_g2_change_intelligence_c3_five_cases` |
| §6.2 #1 pr_review uid-first | `scanner/pr_review_integration.py` | `test_g2_pr_review_integration_chain` |
| §6.2 #2 changed_line uid-first | `scanner/changed_line_security.py` | `test_g2_changed_line_security_chain` |
| §6.2 #3 test_generator uid-first + positional retained | `scanner/security_test_generator.py` | `test_g2_security_test_generator_chain` |
| §6.2 #4 fix_patch uid preference | `scanner/fix_patch_intelligence.py::_deterministic_finding_id` | `test_g2_fix_patch_intelligence_chain` |
| §6.2 #5/#6 attack graph/view uid-first | `core/attack_graph.py` ×2, `reporting/attack_path_view.py` | `test_g2_attack_graph_chain`, `test_g2_attack_path_view_chain` |
| §4 R-6 evidence chain + 4 linkage tests | `core/evidence_adapter.py` + 4 updated test files | R6-T1..T6 + updated linkage tests |
| §5 R-7 duplicate policy | AUD-S03 (`tools/report_audit.py`) + tests | R7-T1..T5 + `test_b8_full_gate_rejects_duplicate_uid` |
| §3.2/§3.4/§3.6 propagation + absence/malformed policy (Rev.3) | consumers + AUD-S03 (Interpretation A) | G13 N1–N6, `test_g3_malformed_uid_flagged_by_b8_not_repaired`, `test_b8_clean_on_uid_bearing_and_legacy_rows` |
| §11 G13 N7/N7b constrained line-shift + ordinal rebinding | identity core (frozen) | `test_g13_n7_constrained_line_shift`, `test_g13_n7b_ordinal_rebinding_disclosed` |
| §8 dedup invariance (G4/G5/G7/G12) | no dedup code touched | `test_g4_*`, `test_g5_*`, `test_g7_*`, `test_g12_*` + `w2_dedup_survivors.json` |
| §6.1 #4 Excel Stable ID | `reporting/excel_report.py::_findings` | `test_w3_excel_stable_id_column_present_uid_preferred`, `test_w3_excel_row_order_and_counts_unchanged` |
| §6.1 #8 PDF optional column | **DEFERRED (disclosed)** | n/a |
| §6.1 #5 VEX deterministic id (Wave 4) | **NOT STARTED (excluded)** | n/a |
| §2.5 prohibitions / §3.1 sole generator | no consumer generates uids | `test_g13_n5_consumers_never_generate_uids`, `test_w4_legacy_payload_produces_no_uid_anywhere` |
| Cross-wave integration (register task INT-01 — Waves 1–3 validation; distinct from contract Wave 4/VEX, which remains excluded and not started) | tests | `test_w4_uid_flows_to_every_approved_consumer`, `test_w4_sarif_webhook_json_agreement`, `test_w4_repeat_builds_deterministic`, `test_w4_error_and_failure_behavior_degenerate_rows` (node names retain the original `test_w4_` prefix) |

## 7. Test and regression results

Focused suites (all exit codes captured directly, rc 0):

| Suite set | Scope | Result |
|---|---|---|
| Identity/SARIF/webhook/B8/evidence | `test_finding_identity.py`, `test_finding_identity_phase_b.py`, `test_sarif_codeflows.py`, `test_phase5_webhook_export.py`, `test_report_audit_gate.py`, `test_v11_evidence_normalization_integration_v1.py`, `test_v11_evidence_adapter.py`, `test_v11_llm01_end_to_end_persistence_audit_v2.py` | **122 passed** |
| Wider consumer set (Wave-1 134-set) | `test_c2_windows_script_rules.py`, `test_t115_deterministic_output.py`, `test_val_report_a_b.py`, `test_report_parity.py`, `test_v11_self_scan_exclusions.py`, `test_phase5_pr_decoration.py` | **134 passed** (unchanged) |
| Presentation/Excel/triage/attack-path | 10 modules incl. `test_cvss_excel_render.py`, `test_findings_file_path.py`, `test_report_count_parity.py`, `test_t96_triage_spa.py`, `test_v11_attack_path_publication.py`, `test_accuracy_layer.py` | **113 passed** |
| Phase-B file (G/R6/R7/N/W3 + integration) | `tests/test_finding_identity_phase_b.py` | **62 passed** (17 Wave-1 + 45 Wave-2/3 + integration [INT-01]) |
| Script-style linkage tests | linkage_v6, real_llm_traceability, llm01_v3 | rc 0 each (uid-preferred PASS lines present) |
| Compilation | `py_compile`/`compileall` over all changed/new files | OK |

**Full frozen-pin regression (final Waves 1–3 tree):**

| Field | Value |
|---|---|
| Exact command | `cd "D:\Data\Code test\R-SecOpsX_P0_AUDIT" && RSECOPSX_LIVE_FEEDS=0 B3ID_RUN_TAG=waves23_final_20261119T173500Z PYTHONPATH="C:\Users\janan\AppData\Local\Temp" python -m pytest -q -rf -rs -p b3id_pin_plugin > audit_output/b3id_phase_b_waves23/waves23_regression.log 2>&1` |
| Result | **3 failed, 5,288 passed, 75 skipped, 0 errors — population 5,366** |
| **pytest exit code** | **1 (direct capture, `PYTEST_RC=1` in `waves23_pytest_rc.txt` + appended to the log)** |
| Duration | 866.30 s (0:14:26) — below all historical full-suite durations (957.24–1,142.46 s); no contention this run |
| Pin activation proof | `pin_activation_proof_waves23_final_20261119T173500Z.json` — LIVE_FEEDS=0 ✓, effective CACHE_FILE = pin ✓, pin sha256 `9d7aa226…` at activation ✓, memo cleared ✓, pid 24980, activated 2026-11-19T17:18:44Z |
| Population arithmetic | 5,320 (Wave-1 corrected tree) + 46 added tests (45 phase_b + 1 normalization-integration) = 5,366 — **exact** |

## 8. Historical failure reconciliation

| # | Node ID | Class | Basis |
|---|---|---|---|
| 1 | `tests/test_corpus_replay.py::test_emitter_check_passes_on_committed_artifacts` | Historical baseline failure | exact identity; same emitter `--check` STALE-message shape as baseline tracebacks |
| 2 | `tests/test_supply_chain_trust_signals.py::test_package_release_date_still_counts_as_freshness` | Historical baseline failure | exact identity (baseline `02_failures_short_tb.log`) |
| 3 | `tests/test_supply_chain_trust_signals.py::test_looks_recent_ignores_missing_and_advisory_dates` | Historical baseline failure | exact identity |

**New failures: 0. Resolved historical: 0. Unexplained: 0.** Skip set: 75 across 56 nodes, identity-exact vs the accepted run-3 `-rs` baseline (zero new, zero gone). T116 passed (ratified disclosure retained); T119 skipped (ratified class); R-FR3-2 redos envelope passed; F-W1-2 walk test **passed** this run. Duration 866.30 s is faster than every historical full-suite run (957.24 s minimum) — favorable, no anomaly raised. Comparison with the Wave-1 corrected-tree run: only deltas are +45 phase-B tests and +1 normalization test (all passed) — the failure and skip sets are identical.

Log-shape note: this pytest configuration emits the FAILURES tracebacks + count line but no `FAILED` short-summary lines — identical shape to every retained prior log (`wave1_regression.log`, `wave1corr_regression.log`), so identity evidence is the FAILURES section + count line (verified consistent).

## 9. Finding identity and SARIF consistency

- UID generation remains sole-owned by frozen `core/finding_identity.py`; no consumer fabricates `b3id1-` values (N5 tests + cross-surface legacy sweep).
- SARIF: `rsecopsxFindingUid/v1` == payload `finding_uid` on every uid-bearing result (Wave-1 G3 23/23 byte-proof vs accepted baseline + INT-01 integration agreement test); legacy `primaryLocationLineHash` values byte-identical to the accepted snapshot (23/23 ordered-equal; also pinned by `test_w4_sarif_webhook_json_agreement`).
- Webhook: additive `finding_uid`; uuid5 `finding_id` unchanged; v1→v2 schema string transition disclosed (Wave 1).
- Evidence: R-6 singular relationship field (uid when present, uuid5 tail otherwise); historical value preservation proven (R6-T2/T3); cross-version RESOLUTION OPEN (§4.3).
- Excel: `Stable ID` mirrors payload uid order 1:1; legacy rows render honest blanks.
- Group/dedup domains untouched: survivor tuples + occurrences + snippets byte-identical to the accepted baseline (G12).

## 10. Security and compatibility analysis

- **Additive-only migration:** every consumer's full legacy fallback chain retained byte-verbatim; legacy inputs produce byte-legacy outputs (per-consumer exact-fallback assertions + INT-01 integration-class sweep, `test_w4_*` node prefix). No output field removed or repurposed.
- **No control weakened by the Rev.3 clarification:** AUD-S03 retains malformed/duplicate/drift fail-closed behavior; absence-as-fall-through codifies §3.4's already-approved semantics at the audit gate and resolves F-W1-3. Residual risk (a wholly uid-less NEW artifact passes format/duplicate checks vacuously) is documented and mitigated by sole-generator assignment + G13 uid-survival tests at all four real normalize sites.
- **Identity-domain separation:** three generators/namespaces untouched (uuid5 `finding_id`, b3id1 `finding_uid`, `tkt_` tickets); `group_key` never reinterpreted as finding identity (R6-T5); `evidence_id` domain untouched.
- **Determinism:** G1 repeat-identical (instrument ×2), G11-class parity, INT-01 integration repeat-build determinism (`test_w4_repeat_builds_deterministic`); N4 normalization determinism; worker-independent.
- **Compatibility:** standing artifacts untouched (17 artifacts / 513 findings / 0 uids remain B8-clean); protected files hash-verified unchanged PRE==POST; frozen files byte-untouched; `stash@{0}` intact; no destructive git operations; V11 never accessed.

## 11. Known limitations and deferred items

| # | Item | Status |
|---|---|---|
| 1 | F-W1-2 single-walk timing anomaly | unresolved non-blocking observation (owner PART A #4); NOT re-run; passed this run |
| 2 | G-W1-1 baseline uid-list limitation | documented; uid-level bridge via byte-identical fingerprint/survivor rows; full uid list recorded from corrected tree onward |
| 3 | Historical relationship RESOLUTION (§4.3 property 3) | OPEN — no resolver authorized |
| 4 | PDF optional identity column | DEFERRED with disclosure (contract-sanctioned) |
| 5 | 3 historical baseline failure identities | retained (advisory-data drift class, pre-existing, unchanged shapes) |
| 6 | T116/T119 ratified variances | disclosures preserved (T116 passed, T119 skipped this run) |
| 7 | B8 residual UID-less-new-artifact bypass | documented (Interpretation A; mitigated at pipeline level) |
| 8 | All Waves 1–3 work is UNCOMMITTED working-tree state | no commit/push (PART B); staging/commit is an owner decision |
| 9 | Regression-log shape lacks `FAILED` summary lines | consistent with all retained prior logs; identities carried by FAILURES section + count line |

## 12. Final verdict

### **`ACCEPTED WITH DOCUMENTED LIMITATIONS` — Waves 1–3 meet the contract acceptance criteria**

Gate status: **G1–G13 green** on the final tree (G1–G13 exercised by the 62-test phase-B file + the four updated linkage tests + the standing-artifact sweeps; G1/G12 additionally proven byte-identical against the accepted baseline via the retained instrument). Full regression with **zero new failures** and baseline failure identities preserved (the 3 historical identities, unchanged shapes). Skip identities identity-exact vs the accepted baseline. B8 clean on standing artifacts. Independent-review/FF steps remain owner-governed (no FF performed — nothing was committed).

The verdict is limited by the disclosed limitations in §11 — none of which is a material unexplained failure. Per the governing rule, no unconditional PASS is claimed while known open observations stand (F-W1-2 unresolved class, OPEN §4.3 resolution, deferred PDF column); all are disclosed and none is a correctness defect in the delivered scope.

## 13. Final Git state

| Item | Value |
|---|---|
| HEAD | `0da0d8040a5ad160b903496f49487884c268d7a1` (`0da0d80` — Phase A commit; parent `aa4e2be`) |
| Branch | `feature/r2-multiecosystem-graph` |
| Staged | empty (nothing staged/committed/pushed all session) |
| Modified tracked files | 23 = 2 protected (pre-existing vs-HEAD diffs, hashes stable all session) + 6 Wave-1 files + 15 Wave-2/3 files (11 production — 10 Wave-2 consumer-chain files + the Wave-3 `reporting/excel_report.py` — + 4 linkage-test updates) |
| Untracked (this session) | `audit_output/tasks.md`, `AUTONOMOUS_OVERNIGHT_EXECUTION_LOG.md`, `B3_ID_PHASE_B_WAVE_1_ACCEPTANCE_RECORD.md`, `B3_ID_PHASE_B_IMPLEMENTATION_CONTRACT_REV3_AMENDED.md`, `audit_output/b3id_phase_b_waves23/*` — original session-close snapshot |
| Untracked (added 2026-11-20, verified untracked in Git) | `audit_output/B3_ID_PHASE_B_DOCUMENTATION_RECONCILIATION_RECORD.md` (documentation-only reconciliation; see §14 note) |
| Untracked (prior sessions) | prior Wave-1/Phase-A evidence set incl. `tests/test_finding_identity_phase_b.py` (now Wave-1+2/3 content), `b3id_phase_b_baseline*/` |
| Stash | `stash@{0}` intact (`WIP on fix/dependency-quarantine-edge-join: d39b2aa`) |
| Git operations | none beyond read-only inspection; no commit/push/reset/rebase/merge/clean |
| Documentation reconciliation snapshot (2026-11-20) | after the original session-close inventory above, two documentation-only reconciliation passes amended `tasks.md`, the execution journal (one appended entry each), this report (§13/§14/§6 + the modified-file arithmetic), and created the reconciliation record — tracked-modified count unchanged at 23; untracked porcelain entries 208 → 209 (the reconciliation record). Full detail, verbatim corrections, and the before/after hash ledger: `audit_output/B3_ID_PHASE_B_DOCUMENTATION_RECONCILIATION_RECORD.md` + its 2026-11-20 final-round addendum. The modified-file arithmetic, regression result, verdict, and all limitations above are unaffected. |

Wave-2/3 production diffs vs `0da0d80` (numstat, code files): `accuracy/layer.py` 2/1, `core/attack_graph.py` 4/2, `core/evidence_adapter.py` 1/0, `reporting/attack_path_view.py` 3/1, `reporting/excel_report.py` 13/0, `reporting/triage_spa.py` 5/2, `scanner/change_intelligence.py` 6/1, `scanner/changed_line_security.py` 2/1, `scanner/fix_patch_intelligence.py` 2/1, `scanner/pr_review_integration.py` 1/1, `scanner/security_test_generator.py` 3/2. Wave-2/3 test diffs: 4 linkage files + the phase-B file (Wave-1 content +45 tests).

## 14. Evidence inventory and SHA-256 manifest

Full manifest with sizes: `audit_output/b3id_phase_b_waves23/EVIDENCE_MANIFEST.txt`.

| Artifact | sha256 |
|---|---|
| `audit_output/tasks.md` — **Historical pre-reconciliation / original session-close hash** (superseded; see below) | `fd2c0814c27bc5d69122e49dc35811febd17f3264e22d30060527f16606c8eca` |
| `audit_output/AUTONOMOUS_OVERNIGHT_EXECUTION_LOG.md` — **Historical pre-reconciliation / original session-close hash** (superseded; see below) | `bb3b341829303b9fd93bcfdbec31ccef770a46d8ed590a7b43d3c039e6be8b89` |
| `audit_output/B3_ID_PHASE_B_DOCUMENTATION_RECONCILIATION_RECORD.md` (created 2026-11-20; documentation-only corrections A–C with before/after hashes — **the authoritative hash ledger for tasks.md / journal / this report**) | issued 2026-11-20 as `3fc26b02cf874317ccf026d3737ade17faaefc57c12fa5b952edfd617fa6cb4f`; a 2026-11-20 final-round addendum (same file) documents the §13/§14 labeling pass — current hash recorded in the completion response |
| `audit_output/B3_ID_PHASE_B_WAVE_1_ACCEPTANCE_RECORD.md` | `cd19a1f224586ed4d696797a53a9c1570351aa229b82d04c1a1fa86bc63f6faa` |
| `audit_output/B3_ID_PHASE_B_IMPLEMENTATION_CONTRACT_REV3_AMENDED.md` | `8216ee96e4b42acd4ba9d22532965c8f9ec8c2c4f90fe9fdc5b12d38368ab56d` |
| `tests/test_finding_identity_phase_b.py` | `e32db0758f5fc1e28152f4d039eab1618011990c40d60a3ec9be788ca219f401` |
| `w2_dedup_survivors.json` (G12) | `8ef9a23f28b09a825e275efb39b5a5f33d019e8d8c32016afa553846322fb242` |
| `w2_uidlist.json` / `w2_uidlist_runB.json` (G1) | `decd466232ce1da9c4c3da77704642e4c07c91f1d99c22787a39fa3ed4596247` (byte-identical pair) |
| `w2_parity.json` | `600f95297c0dcd238e82342427ca2045a5c9472bb21887c039422a6b8a2749e8` |
| `waves23_regression.log` (raw stdout+stderr) | `3cd9aaee8674007ee6908d223c86a9fefdaeafd023bade30851777fdb8b85c2a` |
| `waves23_pytest_rc.txt` (`PYTEST_RC=1`) | `115bd0de5a00d7393af8a286e9ecedddbebb1e0425581ceeafb2251db5a2baef` |
| `waves23_integrity_PRE.txt` == `waves23_integrity_POST.txt` | `2b94a4ec4a2deb7a7d7eefddba0fff1c1746177a198a5d087b3bd2d0d118a6f4` |
| `pin_activation_proof_waves23_final_20261119T173500Z.json` | `d7fcecfe52134afa596d2263958b49626b39ffc8c34807774a00336623915a5c` |
| Anchors: Rev.2 contract / Rev.3 amendment / authorization / pin | `8feae873…` / `8216ee96…` / `74f80518…cbfc5fd9a` / `9d7aa226…` |

**Hash-generation note (audit trail):** the two rows labeled "Historical pre-reconciliation / original session-close hashes" above are the values captured when this report's manifest was first written (2026-11-19 session close). They are superseded by the 2026-11-20 documentation reconciliations and are preserved here deliberately — never silently replaced. The authoritative before/after hash chain for `tasks.md`, the execution journal, and this report is maintained in `audit_output/B3_ID_PHASE_B_DOCUMENTATION_RECONCILIATION_RECORD.md` (§5 + final-round addendum), which is the single source of truth for the post-reconciliation values. All other rows in this table were re-verified byte-fresh against the live files on 2026-11-20 (`tests/test_finding_identity_phase_b.py` = `e32db075…`, the w2/waves23 artifacts, and the anchors — all unchanged).

Note: this report file cannot contain its own hash (self-hash limitation, as in the contract §16); its hash is recorded in the session completion response and can be appended to the manifest by the next reader.

---

*Prepared autonomously under `19novtask.md` PART A. Wave 4 and VEX were not started. No commit or push was performed. V11 was not accessed.*
