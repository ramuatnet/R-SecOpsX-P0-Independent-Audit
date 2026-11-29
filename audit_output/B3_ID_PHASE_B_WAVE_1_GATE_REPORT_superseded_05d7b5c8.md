# B3-ID Phase B — Wave 1 Gate Report

**Task:** Phase B Wave 1 regression closure & gate acceptance (implementation + independent validation).
**Date:** 2026-11-19
**Repository:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` — branch `feature/r2-multiecosystem-graph`, HEAD `0da0d80`
**V11:** never accessed. **Wave 2:** not started (reconnaissance retained read-only). **Wave 4:** unauthorized.

> Evidence-label legend used throughout: **[V]** independently verified in this gate · **[A]** agent-reported from the Wave-1 implementation session · **[I]** evidence-based interpretation · **[U]** unresolved limitation.

---

## 1. Executive summary

The Wave-1 full regression completed under the frozen advisory pin and reconciles **exactly** against the accepted normalized baseline in population, skip identities, and the three historical failure identities. One **new** failure identity appeared (`test_single_walk.py::test_walk_10k_file_tree_is_fast`, a wall-clock guard) in a run that was globally **6.2× slower** than baseline; per the governing rule it is **not** classified environmental on timing alone and is carried as **unresolved (F-W1-2)**. The independent scope audit found one **mandatory-criterion breach in the delivered diff itself (F-W1-1)**: a Wave-1 edit to `tests/test_sarif_codeflows.py` re-indented legacy assertions and demoted a loop, violating the contract's "legacy asserts byte-unchanged" requirement. It was **not repaired** (task rule: no repair without an explicit follow-up decision). A third open item (F-W1-3) is the B8 missing-uid semantics ambiguity, which needs an owner ruling.

**Gate verdict: D. FAIL — WAVE 1 NOT ACCEPTED** (§18). The blocking item F-W1-1 is a 7-line re-indent away from repair; re-gate conditions are listed in §18.

---

## 2. Repository state and commit anchor

All captured at task start and re-verified at report time. **[V]**

| Item | Value |
|---|---|
| Branch | `feature/r2-multiecosystem-graph` |
| HEAD | `0da0d80` `feat(identity): B3-ID Phase A -- finding_uid minting + canonical sort + T1-T14 tests` — confirmed present in history (parent `aa4e2be`) |
| Staged | empty (both checks) |
| Stash | `stash@{0}` intact (`WIP on fix/dependency-quarantine-edge-join: d39b2aa`) |
| Tracked mods | 8 = 2 protected + 6 Wave-1 files (§10) |
| Untracked (Wave-1 relevant) | `tests/test_finding_identity_phase_b.py` (new, authorized by contract §13.2) |
| Git operations performed | none (no commit/push/reset/rebase/merge/cleanup) |

## 3. Authorization and contract anchors **[V]**

| Artifact | sha256 | Size | Status |
|---|---|---|---|
| `audit_output/B3_ID_PHASE_B_IMPLEMENTATION_CONTRACT.md` | `8feae8737f28a3d1f9ebe6bb784a9db8bbced84ff0593d36949161d78a905239` | 92,556 B | unmodified (approval anchor intact) |
| `audit_output/B3_ID_PHASE_B_CODING_AUTHORIZATION_REQUEST.md` | `74f805181a917449e3f5df0a11cc8f98f9eece9d01add0e777a30f3cbfc5fd9a` | 18,939 B | unmodified since issuance (signed: "Authorize Waves 1–3") |
| `tests/replay/vuln_cache_pinned.json` (frozen pin) | `9d7aa22614ce1162ba402841e9d7d0f834dbfcf9cdbd72291991172c51682759` | 122,555 B | unmodified before AND after the run |

**F-W1-5 (Info) — task quotation erratum [V]:** the task quotes the authorization-record hash as `74f80518…a30f3cbcf5fd9a`; the file's actual hash (verified at issuance and again in this gate) is `74f80518…a30f3cbfc5fd9a` — adjacent transposition `cbcf5`/`cbfc5` in the quotation. The file is authoritative and unmodified; the signed record itself is unaffected.

## 4. Wave 1 implementation scope (as executed) **[V]**

Per contract §10 Wave 1 (machine-readable identity surfaces, zero legacy change) and the signed record:

- `reporting/sarif_export.py` — additive `partialFingerprints["rsecopsxFindingUid/v1"]` (new `SARIF_UID_KEY` + `_fingerprints()` helper); legacy `primaryLocationLineHash` formula untouched.
- `reporting/webhook_export.py` — `finding_uid` added to `_WEBHOOK_FINDING_FIELDS` (first position); `WEBHOOK_SCHEMA` v1 → v2; docstrings updated.
- `tools/report_audit.py` — new `_check_sast_uid` registered as **AUD-S03** (B8 extension: uid format / SARIF agreement / R-7 duplicates); AUD-S01/S02 untouched.
- Tests: `tests/test_finding_identity.py` T10 pin flip; `tests/test_sarif_codeflows.py` additive uid assertions; `tests/test_phase5_webhook_export.py` projection subset pin extension; NEW `tests/test_finding_identity_phase_b.py` (17 tests: G1/G3/G8 + B8 + webhook).

## 5. Source-file changes **[V]** (git numstat vs `0da0d80`)

| File | +/− | Change |
|---|---|---|
| `reporting/sarif_export.py` | 24 / 3 | constant + `_fingerprints()` helper; call-site switch (3-line literal → 1-line call) |
| `reporting/webhook_export.py` | 7 / 2 | schema bump + tuple prepend + docstring |
| `tools/report_audit.py` | 80 / 0 | `_check_sast_uid` + CHECKS entry (append-only) |

No other source file differs from `0da0d80`. No legacy formula, fallback chain, or output field was removed or altered in source (T9-class legacy preservation re-verified by `tests/test_finding_identity.py::test_t09_legacy_fields_unchanged` and G3 legacy-key tests, all green in retained evidence).

## 6. Test-file changes **[V]**

| File | +/− | Nature |
|---|---|---|
| `tests/test_finding_identity.py` | 17 / 3 | T10 flip (disclosed in-scope inversion, §7.2): presence pin added, absence direction retained as the legacy case; function renamed `test_t10_sarif_identity_untouched` → `test_t10_sarif_uid_key_presence_pin` |
| `tests/test_sarif_codeflows.py` | 39 / 7 | 3 additive uid tests appended — **but the 7 deletions are NOT additive-only: see F-W1-1** |
| `tests/test_phase5_webhook_export.py` | 3 / 3 | docstring v1→v2; subset pin `<=` set literal gained `finding_uid` (pin **expanded**, nothing removed or weakened) |
| `tests/test_finding_identity_phase_b.py` | new, 17 tests | Wave-1 gate tests (contract §10 Wave-1 list) |

## 7. Targeted test results **[V]** (retained logs, re-run at gate time on the unmodified tree)

| Suite | Command | Result | Evidence |
|---|---|---|---|
| 59-set (affected files) | `pytest tests/test_finding_identity.py tests/test_finding_identity_phase_b.py tests/test_sarif_codeflows.py tests/test_phase5_webhook_export.py tests/test_report_audit_gate.py -q` | **59 passed** in 12.55s | `wave1_targeted_59.log` |
| 134-set (wider consumers) | `pytest tests/test_c2_windows_script_rules.py tests/test_t115_deterministic_output.py tests/test_val_report_a_b.py tests/test_report_parity.py tests/test_v11_self_scan_exclusions.py tests/test_phase5_pr_decoration.py -q` | **134 passed** in 129.10s | `wave1_wider_134.log` |
| Total targeted | — | **193 passed** | both logs |

The earlier implementation-session runs (59 + 134) reproduced exactly at gate time. **[A→V: agent-reported counts independently re-verified from retained output.]**

## 8. Full regression results **[V]**

**Execution record:**

| Field | Value |
|---|---|
| Command (verbatim) | `cd "D:\Data\Code test\R-SecOpsX_P0_AUDIT" && RSECOPSX_LIVE_FEEDS=0 PYTHONPATH="%TEMP%" python -m pytest -q -rf -rs -p b3id_pin_plugin > audit_output/b3id_phase_b_baseline/wave1_regression.log 2>&1` |
| Start | 2026-11-19T12:39:44.83Z (pin-plugin activation proof, pid 14368) |
| End | 2026-11-19T14:19:19.39Z (log mtime) |
| Duration | **5,970.73s (1:39:30)** per pytest summary |
| Result | **4 failed, 5,240 passed, 75 skipped** (population 5,319) |
| Raw output | `audit_output/b3id_phase_b_baseline/wave1_regression.log` (17,488 B) — complete dots + FAILURES + short summary + skip identities |

**Frozen-cache verification [V]:** `pin_activation_proof_untagged.json` proves for this exact process: `RSECOPSX_LIVE_FEEDS=0`, effective `CACHE_FILE = tests/replay/vuln_cache_pinned.json`, pin sha256 `9d7aa226…`, cache memo cleared at startup. Pin hash re-verified unchanged after the run; live cache `data/.vuln_cache.json` unchanged (`ad35c9ce…`, mtime 12:38:49Z = pre-run). No live fallback, no network refresh.

**F-W1-6 (Info) — evidence-capture deviations [V]:** (a) the background wrapper's reported exit code **0 is the `tail` command's status** (compound `;` chain swallowed pytest's exit code); pytest's true exit status is **derived = 1** from its own `4 failed` summary. Future captures must record `PYTEST_RC=$?` explicitly. (b) The plugin wrote `pin_activation_proof_untagged.json` (no `B3ID_RUN_TAG` was set) — a NEW file in the normalized evidence dir; no existing evidence file was modified or deleted.

## 9. Baseline reconciliation **[V]**

| Run | Failed | Passed | Skipped | Population | Duration |
|---|---|---|---|---|---|
| **2a — run of record (frozen)** | 3 | 5,222 | 74 | 5,299 | 15:57 |
| 2b — supplementary (frozen) | 4 | 5,221 | 74 | 5,299 | 17:20 |
| 3 — supplementary (frozen, `-rs`) | 3 | 5,221 | 75 | 5,299 | 17:44 |
| **Wave 1 regression (frozen)** | **4** | **5,240** | **75** | **5,319** | **1:39:30** |

**Population:** 5,319 = 5,299 + **exactly 20** (17 tests in `test_finding_identity_phase_b.py` + 3 additive tests in `test_sarif_codeflows.py`). Exact — no unexplained collection delta.
**Passes:** Δ+18 vs 2a = +20 new tests − 1 (walk test P→F) − 1 (t119-class P→S). Fully accounted.
**Failures:** Δ+1 = the single new identity (§10).
**Skips:** Δ+1 vs 2a = the documented T119 variance class; **identity-exact vs run 3** (§10).
**Duration:** 1:39:30 vs 15:57 (2a) / 17:20 (2b) / 17:44 (3) — **6.2× the run-of-record duration**; materially slower than every baseline run (historical spread 16–31 min incl. live-cache Phase-A runs). Carried as evidence for F-W1-2.

## 10. Failure and skip identity reconciliation **[V]**

**Failures (4):**

| # | Node ID | Classification | Basis |
|---|---|---|---|
| 1 | `tests/test_corpus_replay.py::test_emitter_check_passes_on_committed_artifacts` | **(1) Historical baseline failure** | exact historical identity; same STALE-message shape (`cve-2026-2950` lodash label vs cache) as baseline tracebacks |
| 2 | `tests/test_supply_chain_trust_signals.py::test_package_release_date_still_counts_as_freshness` | **(1) Historical baseline failure** | exact identity; same assertion at `:153` as baseline `02_failures_short_tb.log` |
| 3 | `tests/test_supply_chain_trust_signals.py::test_looks_recent_ignores_missing_and_advisory_dates` | **(1) Historical baseline failure** | exact identity; same assertion at `:170` as baseline |
| 4 | `tests/test_single_walk.py::test_walk_10k_file_tree_is_fast` | **(5) Unresolved discrepancy** (environmental-class evidence, see F-W1-2) | NEW identity; wall-clock `4.52s` vs `<3.0s` budget |

- **New failure identities: 1** (#4). **Resolved historical failures: 0.**
- T116 (`test_t116_resource_limits.py::test_gate_cli_probes_all_enforcement_paths`): **passed** this run; its ratified variance disclosure is retained unchanged (one-shot watchdog class, micro-cause unresolved — not reclassified).
- T119 (`test_t119_image_scan.py` skip node `:477`): **skipped** this run — member of the run-3-exact skip set; ratified environmental-variance disclosure retained (2a-passed/2b-inferred/3-skipped).
- Redos flake (R-FR3-2, `test_fr3_s2_one_spinner_thread_envelope`): **passed** this run; in-class flake did not materialize; disclosure retained.

**F-W1-2 — new failure `test_walk_10k_file_tree_is_fast` [V/I/U]:**
- *Verified:* failure text = `one walk of a 10k-file tree took 4.52s -- the single-pass walk regressed toward per-engine re-walking` (budget 3.0s; the test is a documented wall-clock regression guard). The test and `core/file_index.py` are **byte-untouched** by the Wave-1 diff (scope audit, §10).
- *Verified:* whole-suite duration inflated 6.2× vs run-of-record in the same process — evidence of a host-performance event during the run.
- *Interpretation:* zero causal path exists from the authorized Wave-1 diff (SARIF/webhook/audit-gate surfaces) to filesystem walking; the shape (fresh 10k-file tmp tree + wall-clock budget) is the classic host-load/AV-sensitive class.
- *Unresolved:* the rule "never classify a new failure as environmental merely because it is timing-sensitive" is honored — **classification stays open**. Micro-cause not proven (no process-level telemetry was captured). Requested disposition (T116 precedent): owner authorizes a single-test repeat, or accepts an environmental-class disposition on the recorded evidence. **Not dismissed.**

**Skips (75 / 56 nodes) [V]:** identity-**exact** match against the accepted `-rs` baseline (`03_skip_identities.log`, run 3): zero new skip nodes, zero gone, zero count deltas. (Rust-unbuilt classes ×23-ish nodes, conftest ×6, t14 ×15, spdx ×36, artifact-snapshot classes, t119 `:477` — all identical.)

## 11. B8 absence-tolerance assessment (mandatory review) **[V/I/U]**

Implementation under review: `tools/report_audit.py::_check_sast_uid` (AUD-S03) — flags **malformed** uids (non-empty, fails `^b3id1-[0-9a-f]{32}$`), flags **duplicates** (R-7), flags **SARIF/payload drift** both ways; **tolerates absent/None/empty uids** (no flag).

Answers to the seven mandated questions:

1. **Is missing-UID fall-through explicitly permitted by the contract?** *Partly.* §3.4 row 1 explicitly mandates fall-through for **consumers** ("deterministic, no crash, no fabrication"); §3.4/§3.6 explicitly name **only malformed** values as the class surfaced by B8. The phrase "uid format `^b3id1-[0-9a-f]{32}$` on **every finding**" (Tier-1 #6) is the only textual hook for flagging MISSING uids, and it is in tension with the same row's acceptance item "B8 clean on standing `data/outputs` artifacts" (which carry zero uids). **This is a genuine contract ambiguity (F-W1-3).**
2. **Is malformed always surfaced?** Yes, for dict findings with a non-empty uid value (direct format flag; malformed SARIF keys also surface via the drift check). Non-dict rows are skipped (consistent with AUD-S01). Whitespace-only values are treated as missing per §3.4 ("None/'' treated as missing"). [V]
3. **Does absence tolerance apply only to legitimate legacy artifacts?** **No — this is the residual gap [U].** The gate cannot date artifacts; tolerance applies to any absent uid, including hypothetically broken NEW artifacts. Mitigations: the uid is assigned at exactly one pipeline site (sole generator, `build_report_payload`), so a pipeline-produced payload always carries uids; Wave-2 G13/N1–N2 tests will pin uid survival through all four normalize sites. The audit gate alone cannot distinguish "pre-migration artifact" from "post-migration artifact that lost uids".
4. **Can the implementation distinguish malformed from absent?** Yes — separate code paths, separately tested (`test_g3_malformed_uid_flagged_by_b8_not_repaired` vs `test_g3_missing_uid_key_absent_never_fabricated`). [V]
5. **Could missing uids allow invalid new artifacts to bypass the control?** **Yes [U]** — vacuously, as in (3). The SARIF-agreement check still binds when a SARIF artifact exists (uid-less payload + uid-keyed SARIF = flagged), but a wholly uid-less artifact pair passes. Documented as the residual risk of the tolerant reading.
6. **Is the standing-artifact acceptance condition genuinely satisfied?** Under the tolerant reading: **yes [V]** — `test_b8_clean_on_standing_artifacts` (in the retained 59-log) sweeps all 17 standing `data/outputs/*/clean_report.json` artifacts (+ their SARIFs) clean. Under the strict reading of "on every finding": **no** — every standing finding would be flagged, making the contract's own acceptance item unsatisfiable without regenerating all standing artifacts. Interpretation-dependent → F-W1-3.
7. **Is the behavior adequately tested?** For the implemented semantics: yes (malformed / duplicate / drift / mixed clean / standing sweep / full-gate accept+reject — 7 tests). Not tested: artifact-age discrimination (not implementable as designed). [V]

**F-W1-3 (owner clarification requested) [U]:** which reading governs — (a) **tolerant** (current implementation; consistent with §3.4/§3.6 and the standing-artifact acceptance item; residual bypass risk in (3)/(5)) or (b) **strict** (every finding must carry a well-formed uid; standing-artifact acceptance item must then be re-scoped or artifacts regenerated). This gate does **not** certify the tolerant semantics as owner-approved.

## 12. Webhook compatibility assessment **[V]**

- Legacy fields: all 11 retained in `_WEBHOOK_FINDING_FIELDS`; projection loop unchanged; values unchanged (fixtures pass; `finding_id`/`rule_id`/all others asserted present in `test_webhook_projection_carries_finding_uid_additively` + retained legacy tests).
- `finding_uid` is **additive** (prepended to the tuple); absent-uid findings project exactly the legacy field set (`test_webhook_projection_omits_absent_uid`).
- No old assertion weakened or deleted: the projection subset pin `set(projected) <= {…}` **gained** `finding_uid` (expansion to cover the new field — strengthening, disclosed); every other assertion byte-unchanged.
- No unrelated schema changes: only the version string + tuple member + docstrings.
- **Compatibility verdict: COMPATIBLE for field-level consumers (new field ignorable), with the disclosed v1→v2 schema-string bump as the single visible transition** — a consumer that hard-pins `schema == "rsecopsx.findings-webhook/v1"` would see the change (that is the contract-mandated disclosure mechanism). Deterministic: uid propagates verbatim from the payload; `test_webhook_projection_is_deterministic` retained green.

## 13. SARIF UID behavior assessment **[V]**

- Additive key `rsecopsxFindingUid/v1` present exactly when the finding carries a non-empty `finding_uid`; value = the JSON uid verbatim (never fabricated, never repaired).
- Legacy `primaryLocationLineHash` formula AND per-finding values byte-identical (`test_g3_legacy_key_byte_identical_with_uid_present`, T10 legacy direction, `test_identity_and_fingerprint_stable_with_codeflows`).
- Absence-safe: uid-less findings emit no uid key (`test_g3_missing_uid_key_absent_never_fabricated`).
- Malformed uid: emitted verbatim, surfaced by AUD-S03 (never consumer-side repaired) — `test_g3_malformed_uid_flagged_by_b8_not_repaired`.
- Repeat-build determinism: `test_g1_uid_multiset_identical_across_repeats`, `test_uid_key_stable_across_builds_with_codeflows`.
- Cross-engine: distinct engine tokens → distinct uids, SARIF key == JSON uid (`test_g8_*`).
- G3 standing-corpus comparison against `baseline/09_sarif_snapshot.json`: **not executed in this gate** — gap **G-W1-1** (§17).

## 14. T10 and CodeFlows assessment

- **T10 [V]:** flip executed exactly as the contract's disclosed test-impact item — both directions pinned (`test_t10_sarif_uid_key_presence_pin`): uid-bearing → key present == JSON uid; uid-less → key absent (historical behavior preserved). No detection breadth change beyond the contract.
- **CodeFlows [V]:** three additive uid assertions appended (`test_uid_key_present_and_equal_to_json_uid`, `test_uid_key_absent_for_legacy_findings_never_fabricated`, `test_uid_key_stable_across_builds_with_codeflows`) and pass. **BUT the "legacy asserts byte-unchanged" requirement is BREACHED — F-W1-1:**
  - The Wave-1 edit's re-emission of the legacy `test_codeflow_structure_is_sarif_2_1_0_shaped` tail **de-indented** `for tfl in tf["locations"]:` from 12→8 spaces, moving it **out of** the `for tf in flow["threadFlows"]:` loop (pristine `0da0d80` line 83 = 12-space nested; current line 83 = 8-space sibling).
  - Effect: for multi-threadFlow codeFlows, only the LAST threadFlow's locations are structurally validated (Python loop-var leak). Current engine output emits exactly one threadFlow per codeFlow (`_code_flows`), so no present fixture false-greens — **latent coverage weakening**, not a current behavioral break.
  - Contract impact: §6.1 #9 "existing asserts untouched" and §7.2 "legacy asserts byte-unchanged" — **failed as delivered**. Detected by this gate's scope audit (the 7 deletions in an "additive" diff were the tell).
  - **Not repaired** (task rule). Exact repair: byte-restore the 7-line block from `0da0d80` (12/16-space nesting), then re-run `test_sarif_codeflows.py` + the targeted sets.

## 15. Requirement-to-test traceability matrix **[V]**

| Contract requirement | Source file | Test file / node IDs | Evidence | Result |
|---|---|---|---|---|
| SARIF UID extension (§7.1, Tier-1 #1) | `reporting/sarif_export.py` (`SARIF_UID_KEY`, `_fingerprints`) | `test_finding_identity_phase_b.py::test_g3_uid_key_present_and_equals_json_uid`, `::test_g3_missing_uid_key_absent_never_fabricated`, `::test_g3_legacy_key_byte_identical_with_uid_present`; `test_sarif_codeflows.py::test_uid_key_*` (3); `test_finding_identity.py::test_t10_sarif_uid_key_presence_pin` | `wave1_targeted_59.log` (59 passed) | **PASS** |
| Webhook UID (§6.1 #3) | `reporting/webhook_export.py` | `test_finding_identity_phase_b.py::test_webhook_projection_carries_finding_uid_additively`, `::test_webhook_projection_omits_absent_uid`; `test_phase5_webhook_export.py` (module, 10 green) | `wave1_targeted_59.log` | **PASS** (schema bump disclosed) |
| B8 UID validation (§6.1 #6, R-7) | `tools/report_audit.py` (`_check_sast_uid`/AUD-S03) | `test_finding_identity_phase_b.py::test_b8_duplicate_uid_flagged_r7`, `::test_b8_clean_on_uid_bearing_and_legacy_rows`, `::test_b8_full_gate_rejects_duplicate_uid`, `::test_b8_full_gate_accepts_clean_uids`, `::test_b8_clean_on_standing_artifacts`, `::test_g3_malformed_uid_flagged_by_b8_not_repaired`, `::test_g3_sarif_agreement_mismatch_flagged`, `::test_g3_sarif_agreement_ok_when_keys_match` | `wave1_targeted_59.log`; standing sweep over 17 artifacts | **PASS as implemented** — interpretation open (F-W1-3) |
| T10 behavior (§7.2 disclosed flip) | `tests/test_finding_identity.py` | `::test_t10_sarif_uid_key_presence_pin` | `wave1_targeted_59.log` | **PASS** (both directions) |
| CodeFlows assertions (§6.1 #9, §7.2) | `tests/test_sarif_codeflows.py` | 3 additive uid tests **+ 5 legacy tests** (one = F-W1-1 site) | `wave1_targeted_59.log` (all green) | **FAIL on "legacy asserts byte-unchanged"** (F-W1-1) — additive half PASS |
| Deterministic output (G1; §11.1) | `core/finding_identity.py` (untouched) + Wave-1 surfaces | `test_finding_identity_phase_b.py::test_g1_uid_multiset_identical_across_repeats`, `::test_g1_perturbation_changes_only_the_edited_finding`; `test_t115_deterministic_output.py` (module green) | `wave1_targeted_59.log`; `wave1_wider_134.log` | **PASS** (unit level) — standing-corpus artifact comparison = G-W1-1 gap |

**Gaps in this matrix:** G1/G3 standing-corpus comparisons against baseline artifacts `05_repeat_scan.json` / `09_sarif_snapshot.json` (contract gate procedures) were **not executed** in this gate — **G-W1-1 [U]**. Unit-level G1/G3 tests + the full suite were executed instead. Candidate for the re-gate checklist.

## 16. Scope and protected-evidence verification **[V]**

- Authorized-file conformance: 6 tracked mods + 1 new test file = exactly the contract's Wave-1 file set (§13.1/§13.2 + the mandatory `test_phase5_webhook_export.py` subset-pin touch, disclosed at implementation). No other file differs from `0da0d80`.
- Protected files unchanged (hash-verified before AND after the run): `data/.vuln_cache.json` `ad35c9ce…`, `audit_output/SAST_OVERNIGHT_EXECUTION_REPORT.md` `7b7f3738…`.
- Contract / authorization record / frozen pin: unmodified (§3).
- Baseline evidence: nothing overwritten or deleted; new artifacts only (`wave1_regression.log`, `wave1_targeted_59.log`, `wave1_wider_134.log`, `wave1_wrapper_stdout.log`, `pin_activation_proof_untagged.json`).
- No Git operations; stash intact; ignored `reports/`, `quarantine/`, `backup/` untouched; V11 never accessed.
- No tests removed or skipped to obtain green; the only assertion changes are the contract-disclosed T10 flip and the disclosed webhook pin expansion. **Exception: F-W1-1** (legacy codeFlows test weakened by re-indentation — the one scope/criterion deviation).

## 17. Known limitations and unresolved findings

| ID | Class | Summary |
|---|---|---|
| **F-W1-1** | **Mandatory-criterion breach (blocking)** | codeFlows legacy test re-indented (loop demoted) — "legacy asserts byte-unchanged" failed as delivered; repair specified (§14); not repaired per task rule |
| **F-W1-2** | **New failure identity — unresolved** | `test_walk_10k_file_tree_is_fast` 4.52s > 3.0s; environmental-class evidence (6.2× suite inflation, zero causal path) but not classified on timing alone; owner disposition requested |
| **F-W1-3** | **Contract ambiguity — owner ruling requested** | B8 missing-uid semantics (tolerant vs strict); residual bypass risk of tolerant reading documented (§11) |
| **G-W1-1** | Coverage gap | standing-corpus G1/G3 comparisons vs baseline artifacts not executed in this gate |
| F-W1-4 | Info (disclosure) | contract Test-4 inventory calls `test_prompt` "pytest-collected"; it is fixture text inside a script-style file (assertion sites unchanged) |
| F-W1-5 | Info (erratum) | task's authorization-hash quotation transposed (`cbcf5`/`cbfc5`); file authoritative |
| F-W1-6 | Info (process) | wrapper swallowed pytest exit code (derived = 1); pin proof tag "untagged" |

## 18. Final Wave 1 gate verdict

### **D. FAIL — WAVE 1 NOT ACCEPTED**

Basis (per the verdict rules): a **mandatory acceptance criterion fails as delivered** — F-W1-1 breaches the contract's "legacy asserts byte-unchanged" / "existing asserts untouched" requirement (§6.1 #9, §7.2), proven against pristine `0da0d80`. Independently, a **new failure identity is unresolved** (F-W1-2) and the **B8 semantics need an owner ruling** (F-W1-3) — both are REVIEW-REQUIRED triggers that would preclude PASS even after F-W1-1.

Everything else in Wave 1 is verified green and reconciles exactly: population +20 exact, skip identities exact vs run 3, the three historical failure identities byte-matched, targeted 193/193, frozen-pin proven, protected evidence intact.

**Re-gate conditions (each needs explicit owner authorization):**
1. Repair F-W1-1: byte-restore the 7-line block in `tests/test_sarif_codeflows.py` from `0da0d80`; re-run the 59-set (and optionally the full suite).
2. Disposition F-W1-2: authorize a single-test repeat of `test_walk_10k_file_tree_is_fast` (T116 precedent), or accept an environmental-class disposition on the recorded evidence.
3. Rule F-W1-3: confirm the tolerant B8 reading, or mandate strict mode and re-scope the standing-artifact acceptance item accordingly.
4. Optional: close G-W1-1 (standing-corpus G1/G3 artifact comparisons).

## 19. Explicit Wave 2 authorization boundary

**Wave 2 implementation has NOT started.** Per this task's boundary, the ten consumer-chain modifications, the `evidence_adapter` R-6 linkage, `_deterministic_finding_id`, R-6/R-7 tests, and Wave-2 test implementation are all **pending explicit continuation after Wave 1 gate review**. Wave-2 reconnaissance (chain-site map, linkage-test inventory) is retained as read-only evidence only. **Wave 4 VEX remains unauthorized.** No commit/push was performed or requested.

## 20. Evidence manifest (SHA-256) **[V]**

| Artifact | sha256 | Size |
|---|---|---|
| `audit_output/b3id_phase_b_baseline/wave1_regression.log` | `9c0d48417bc53ec5b74318bdc7cfa41a8d24bc0528be343340929aa3bfbecf52` | 17,488 B |
| `audit_output/b3id_phase_b_baseline/wave1_targeted_59.log` | `2dad843d547bcc46ad80dba0d4e7066c7debd7f4fea4302cabab250bd7eb1201` | 102 B |
| `audit_output/b3id_phase_b_baseline/wave1_wider_134.log` | `49eadf26b89d62f0c4215dff5c31d0090d43a54f69f6b6cadd31a1fc043d3382` | 195 B |
| `audit_output/b3id_phase_b_baseline/wave1_wrapper_stdout.log` | `50de45bbc70a6ba3d9c52d9ecb948862425d2f9e19f6a840e220189743a06b9a` | 397 B |
| `audit_output/b3id_phase_b_baseline_normalized/pin_activation_proof_untagged.json` | `679b254510be8df45030693f1d2fb0cf8e110714f11d644a30fedd297d4b8e17` | 764 B |
| `audit_output/B3_ID_PHASE_B_IMPLEMENTATION_CONTRACT.md` | `8feae8737f28a3d1f9ebe6bb784a9db8bbced84ff0593d36949161d78a905239` | 92,556 B |
| `audit_output/B3_ID_PHASE_B_CODING_AUTHORIZATION_REQUEST.md` | `74f805181a917449e3f5df0a11cc8f98f9eece9d01add0e777a30f3cbfc5fd9a` | 18,939 B |
| `tests/replay/vuln_cache_pinned.json` (pin, unchanged) | `9d7aa22614ce1162ba402841e9d7d0f834dbfcf9cdbd72291991172c51682759` | 122,555 B |
| `data/.vuln_cache.json` (protected, unchanged) | `ad35c9cea30e984e3a67afaabee0a37176812c8b829e5c824864f932e5152fe6` | 23,483,405 B |
| `audit_output/SAST_OVERNIGHT_EXECUTION_REPORT.md` (protected, unchanged) | `7b7f3738dc1149e46eb04751cff5534ef186d003252b4535a14126e7ab55451e` | 13,256 B |
| Baseline compare refs (unchanged): `03_skip_identities.log`, `02_failures_short_tb.log` | (see `b3id_phase_b_baseline_normalized/` manifest) | — |

Referenced but not re-hashed here: the Wave-1 working-tree diff (tracked via git against `0da0d80`) and `tests/test_finding_identity_phase_b.py` (new file, in tree).

---

*Prepared as the Wave-1 gate deliverable under the signed Waves-1–3 coding authorization. This report authorizes nothing; it requests the owner decisions listed in §18 and stops before Wave 2 (§19).*
