# B3-ID Phase B — Wave 1 Gate Report

**Task:** Wave 1 regression closure, blocking-defect documentation & gate report (evidence collection / read-only assessment / documentation only).
**Date:** 2026-11-19
**Repository:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` — branch `feature/r2-multiecosystem-graph`, HEAD `0da0d80`
**Supersession:** this issuance replaces the earlier report at the same path (29,302 B, sha256 `05d7b5c8791fc712f704ff06035a46cd70001a034cde87720766eb74fb23b87d`, preserved verbatim as `audit_output/B3_ID_PHASE_B_WAVE_1_GATE_REPORT_superseded_05d7b5c8.md`), which was written under the prior task's verdict taxonomy and a narrower F-W1-1 evidence spec. Nothing in the evidence base changed between issuances.

> Evidence-label legend: **[V]** independently verified in this gate · **[A]** agent-reported (implementation session) · **[I]** evidence-based interpretation · **[U]** unresolved.

---

## 1. Executive summary

The frozen-pin full regression **completed** (the task's "running @ 36%" snapshot predates its finish) and its evidence is fully recovered. It reconciles **exactly** against the accepted baseline in population (5,319 = 5,299 + 20 new tests), in skip identities (identity-exact vs run 3), and in the three historical failure identities. One **new** failure identity (`test_walk_10k_file_tree_is_fast`, a wall-clock guard) stands **unexplained** (F-W1-2) in a run that was globally 6.2× slower than baseline; it is not classified environmental on timing alone.

The mandatory blocking finding **F-W1-1 stands verified and unrepaired** (per owner boundary): the Wave-1 edit to `tests/test_sarif_codeflows.py` de-indented a legacy loop out of its parent, semantically weakening `test_codeflow_structure_is_sarif_2_1_0_shaped` — a breach of the contract's "legacy asserts byte-unchanged" requirement. Green results do not clear it (§10). The B8 missing-uid semantics remain **ambiguous** (F-W1-3, owner ruling requested).

**Gate verdict: C. REVIEW REQUIRED — WAVE 1 NOT ACCEPTED** (§19). No repair, no Wave 2/3 implementation, and no test modification occurred in this task.

---

## 2. Repository identity and current HEAD **[V]**

| Item | Value |
|---|---|
| Branch | `feature/r2-multiecosystem-graph` |
| HEAD | `0da0d80` `feat(identity): B3-ID Phase A -- finding_uid minting + canonical sort + T1-T14 tests` (parent `aa4e2be`) — present in history |
| Staged | empty |
| Unstaged tracked mods | 8 = 2 protected + 6 Wave-1 files (§5) — identical set at implementation, regression, and both gate verifications |
| Untracked (Wave-1) | `tests/test_finding_identity_phase_b.py` (new; authorized by contract §13.2) |
| Stash | `stash@{0}` intact (`WIP on fix/dependency-quarantine-edge-join: d39b2aa`) |
| Git operations this task | none |
| Working-tree revision tested | `0da0d80` + the uncommitted Wave-1 diff — the tree is unchanged since before the regression (no source/test edit has occurred since; only `audit_output/` documents were written) |

## 3. Coding authorization and contract hashes **[V]**

| Artifact | sha256 (full) | Size |
|---|---|---|
| Contract (approval anchor) | `8feae8737f28a3d1f9ebe6bb784a9db8bbced84ff0593d36949161d78a905239` | 92,556 B |
| Coding authorization record | `74f805181a917449e3f5df0a11cc8f98f9eece9d01add0e777a30f3cbfc5fd9a` | 18,939 B |
| Frozen advisory pin | `9d7aa22614ce1162ba402841e9d7d0f834dbfcf9cdbd72291991172c51682759` | 122,555 B |

**Quotation erratum, independently verified [V]:** the earlier task quotation `74f80518…a30f3cbcf5fd9a` differs from the file's actual hash `74f80518…a30f3cbfc5fd9a` at one place — adjacent transposition `cbcf5` vs `cbfc5`. The actual full hash is recorded above; it was verified at issuance, at the previous gate verification, and again in this task — identical all three times; the file is unmodified. Classified: **quotation erratum only (F-W1-5)** — the signed record is unaffected.

## 4. Wave 1 scope (authorized and implemented)

Contract §10 Wave 1 — machine-readable identity surfaces (zero legacy change); signed authorization "Authorize Waves 1–3", Wave 1 executed only:

| Area | File | Change |
|---|---|---|
| A. SARIF UID key | `reporting/sarif_export.py` | additive `partialFingerprints["rsecopsxFindingUid/v1"]` via new `SARIF_UID_KEY` + `_fingerprints()`; legacy `primaryLocationLineHash` formula untouched |
| B. Webhook | `reporting/webhook_export.py` | `finding_uid` prepended to `_WEBHOOK_FINDING_FIELDS`; `WEBHOOK_SCHEMA` v1→v2; docstrings |
| C. B8 extension | `tools/report_audit.py` | new `_check_sast_uid` registered as **AUD-S03** (uid format / SARIF agreement / R-7 duplicates); AUD-S01/S02 untouched |
| D. T10 flip | `tests/test_finding_identity.py` | disclosed ABSENCE→PRESENCE inversion, both directions pinned |
| E. CodeFlows tests | `tests/test_sarif_codeflows.py` | 3 additive uid assertions — **plus the F-W1-1 defect (§10)** |
| F. New tests | `tests/test_finding_identity_phase_b.py` | 17 tests (G1/G3/G8 + B8 + webhook) |
| (disclosed touch) | `tests/test_phase5_webhook_export.py` | projection subset pin expanded + docstring v2 |

## 5. Actual source and test diffs **[V]** (git numstat vs `0da0d80`)

| File | +/− | Nature |
|---|---|---|
| `reporting/sarif_export.py` | 24 / 3 | helper + constant; 3-line fingerprint literal → 1-line helper call |
| `reporting/webhook_export.py` | 7 / 2 | schema bump, tuple prepend, docstring |
| `tools/report_audit.py` | 80 / 0 | AUD-S03 append-only |
| `tests/test_finding_identity.py` | 17 / 3 | T10 flip (function renamed `test_t10_sarif_identity_untouched` → `test_t10_sarif_uid_key_presence_pin`) |
| `tests/test_sarif_codeflows.py` | 39 / 7 | 3 additive tests + **7-line legacy re-indent = F-W1-1** |
| `tests/test_phase5_webhook_export.py` | 3 / 3 | pin expansion + docstring |
| `tests/test_finding_identity_phase_b.py` | new | 17 tests |

## 6. Targeted test evidence **[V/A]**

Executed pre-regression on the Wave-1 tree and **re-run once at the prior gate on the identical tree**, output retained. No reruns in this task (per restriction).

| Suite | Exact command | Result (retained log) | Exit code |
|---|---|---|---|
| 59-set | `python -m pytest tests/test_finding_identity.py tests/test_finding_identity_phase_b.py tests/test_sarif_codeflows.py tests/test_phase5_webhook_export.py tests/test_report_audit_gate.py -q` | **59 passed** in 12.55s — `wave1_targeted_59.log` (`2dad843d…`) | derived 0 (log ends "59 passed"; wrapper `; tail` capture — F-W1-6 class) |
| 134-set | `python -m pytest tests/test_c2_windows_script_rules.py tests/test_t115_deterministic_output.py tests/test_val_report_a_b.py tests/test_report_parity.py tests/test_v11_self_scan_exclusions.py tests/test_phase5_pr_decoration.py -q` | **134 passed** in 129.10s — `wave1_wider_134.log` (`49eadf26…`) | derived 0 (same class) |

**Tested revision:** working tree = `0da0d80` + Wave-1 diff (uncommitted); identical at pre-regression runs, the full regression, and the retained re-runs. **[V]** (git state re-verified this task).

**Exact node IDs (from the test sources, read-only enumeration):**
- 59-set = 14 (`test_finding_identity.py`: t01–t14 incl. `test_t10_sarif_uid_key_presence_pin`) + 17 (`test_finding_identity_phase_b.py`: `test_g1_uid_multiset_identical_across_repeats`, `test_g1_perturbation_changes_only_the_edited_finding`, `test_g3_uid_key_present_and_equals_json_uid`, `test_g3_missing_uid_key_absent_never_fabricated`, `test_g3_malformed_uid_flagged_by_b8_not_repaired`, `test_g3_sarif_agreement_mismatch_flagged`, `test_g3_sarif_agreement_ok_when_keys_match`, `test_g3_legacy_key_byte_identical_with_uid_present`, `test_g8_cross_engine_distinct_uids_agree_in_sarif_and_json`, `test_g8_missing_engine_uses_unknown_token`, `test_b8_duplicate_uid_flagged_r7`, `test_b8_clean_on_uid_bearing_and_legacy_rows`, `test_b8_full_gate_rejects_duplicate_uid`, `test_b8_full_gate_accepts_clean_uids`, `test_b8_clean_on_standing_artifacts`, `test_webhook_projection_carries_finding_uid_additively`, `test_webhook_projection_omits_absent_uid`) + 8 (`test_sarif_codeflows.py`: 5 legacy incl. the F-W1-1 site `test_codeflow_structure_is_sarif_2_1_0_shaped`, + 3 additive uid) + 10 (`test_phase5_webhook_export.py`) + 7 (`test_report_audit_gate.py`) = 59 (module counts cross-checked against the run total).
- 134-set = the six wider-consumer modules (`test_c2_windows_script_rules.py`, `test_t115_deterministic_output.py`, `test_val_report_a_b.py`, `test_report_parity.py`, `test_v11_self_scan_exclusions.py`, `test_phase5_pr_decoration.py`).

**Distinctions (task §10):** all 193 passed *before* the full regression and were *also* covered inside it (they are part of the 5,240 passes). **Assertions whose semantics were weakened by F-W1-1:** the 7-line location-validation block of `test_codeflow_structure_is_sarif_2_1_0_shaped` only (see §10) — its green status does not establish preserved behavior. A passing count does not override the confirmed contract violation.

## 7. Full regression evidence **[V]**

**Process state:** the exact process (pid 14368, started 2026-11-19T12:39:44.83Z) **COMPLETED** — the task's "approximately 36%" snapshot predates completion. Output fully recovered; **no second regression was launched**.

| Field | Value |
|---|---|
| Exact command | `cd "D:\Data\Code test\R-SecOpsX_P0_AUDIT" && RSECOPSX_LIVE_FEEDS=0 PYTHONPATH="%TEMP%" python -m pytest -q -rf -rs -p b3id_pin_plugin > audit_output/b3id_phase_b_baseline/wave1_regression.log 2>&1` |
| Start | 2026-19-19T12:39:44.83Z (pin-plugin activation proof; pid 14368) |
| End | 2026-11-19T14:19:19.39Z (log mtime) |
| Duration | **5,970.73s (1:39:30)** (pytest summary) |
| Result | **4 failed, 5,240 passed, 75 skipped** (population 5,319) |
| Exit code | wrapper-reported `0` = the `tail` sub-command's status (compound `;` chain — capture deviation F-W1-6); **pytest's true status derived = 1** from its own `4 failed` summary |
| Complete stdout+stderr | `audit_output/b3id_phase_b_baseline/wave1_regression.log` (17,488 B, sha256 `9c0d4841…`) — dots, full FAILURES tracebacks, short summary, complete `-rs` skip identities |
| Wrapper fragment | `wave1_wrapper_stdout.log` (`50de45bb…`) |

**Frozen-cache integrity (task §6) [V]:** activation proof `pin_activation_proof_untagged.json` (sha256 `679b2545…`, tag "untagged" — plugin records `B3ID_RUN_TAG`-less runs under that name; new file, no evidence overwritten): `RSECOPSX_LIVE_FEEDS=0` ✓; effective `CACHE_FILE = tests/replay/vuln_cache_pinned.json` ✓; pin sha256 `9d7aa226…682759` at activation ✓; memo cleared via the approved mechanism (`analysis.validation.replay._pin_advisory_state(replay.DEFAULT_PIN)`) ✓; no live fallback (offline early-return path) and no cache writes (pin mtime 2026-11-09, live cache mtime 12:38:49Z = pre-run) ✓. PRE (task start) and POST (task end) hashes identical: pin `9d7aa226…`, live cache `ad35c9ce…` ✓.

## 8. Baseline comparison **[V]**

| Run | Failed | Passed | Skipped | Population | Duration |
|---|---|---|---|---|---|
| **2a — accepted run of record** | 3 | 5,222 | 74 | 5,299 | 15:57 |
| 2b — supplementary | 4 | 5,221 | 74 | 5,299 | 17:20 |
| 3 — supplementary (`-rs`) | 3 | 5,221 | 75 | 5,299 | 17:44 |
| **Wave 1 regression** | **4** | **5,240** | **75** | **5,319** | **1:39:30** |

- Population: **exact** — 5,299 + exactly 20 added tests (17 + 3).
- Passes Δ+18 vs 2a = +20 new − 1 (walk P→F) − 1 (t119-class P→S) — fully accounted.
- Failures Δ+1 = the single new identity (§9).
- Skips Δ+1 vs 2a = the ratified T119 variance class; vs run 3 the skip set is identity-exact.
- Duration 6.2× the run-of-record — evidence carried under F-W1-2.
- **No baseline equivalence is claimed** (identities differ by one new failure).

## 9. Failure and skip identity reconciliation **[V]**

| # | Node ID | Class | Basis |
|---|---|---|---|
| 1 | `tests/test_corpus_replay.py::test_emitter_check_passes_on_committed_artifacts` | (1) Historical baseline failure | exact identity; same STALE-message shape (`cve-2026-2950` lodash label) as baseline tracebacks |
| 2 | `tests/test_supply_chain_trust_signals.py::test_package_release_date_still_counts_as_freshness` | (1) Historical baseline failure | exact identity; same assertion `:153` as baseline `02_failures_short_tb.log` |
| 3 | `tests/test_supply_chain_trust_signals.py::test_looks_recent_ignores_missing_and_advisory_dates` | (1) Historical baseline failure | exact identity; same assertion `:170` |
| 4 | `tests/test_single_walk.py::test_walk_10k_file_tree_is_fast` | **(5) Unresolved discrepancy** | NEW identity (F-W1-2) |

- **New failures: 1. Resolved historical: 0. Traceback deltas among the historical three: none** (same assertion sites/messages).
- **T116** `tests/test_t116_resource_limits.py::test_gate_cli_probes_all_enforcement_paths`: PASSED this run — ratified variance disclosure retained (class 2 standing; not re-exercised deliberately; micro-cause still unresolved).
- **T119** `tests/test_t119_image_scan.py::test_live_docker_scan_of_own_image` (skip node `:477`): SKIPPED this run — ratified environmental skip variance (class 2/4 per acceptance record); disclosure retained.
- Redos R-FR3-2 flake: passed this run; disclosure retained.
- **Skips: 75 across 56 nodes — identity-exact vs run 3's accepted `-rs` baseline** (zero new, zero gone, zero count deltas) [V].

**F-W1-2 (new failure) [V/I/U]:** verified facts — wall-clock guard failed at 4.52s vs 3.0s budget; the test and `core/file_index.py` are byte-untouched by the Wave-1 diff; whole-suite duration inflated 6.2× in the same process. Interpretation — zero causal path from the authorized diff (SARIF/webhook/audit-gate surfaces) to filesystem walking; classic host-load/AV-sensitive shape. **Unresolved:** per the governing rule, not classified environmental on timing alone; no process telemetry was captured. Requested disposition: owner-authorized single-test repeat (T116 precedent), or accept-on-evidence. **Not dismissed.**

## 10. F-W1-1 — detailed blocking finding **[V]**

**Identifier:** `F-W1-1` · **Severity:** BLOCKING · **Classification:** LEGACY TEST SEMANTIC WEAKENING / CONTRACT COMPLIANCE FAILURE · **Repair attempted:** NONE (owner boundary honored).

**Location:** `tests/test_sarif_codeflows.py`, `test_codeflow_structure_is_sarif_2_1_0_shaped` (current lines 79–89).

**Original structure at `0da0d80` (verified via `git show 0da0d80:tests/test_sarif_codeflows.py`, lines 79–89):**
```python
    for flow in res["codeFlows"]:
        assert isinstance(flow.get("threadFlows"), list) and flow["threadFlows"]
        for tf in flow["threadFlows"]:
            assert tf["locations"]
            for tfl in tf["locations"]:          # 12sp — NESTED inside `for tf`
                loc = tfl["location"]
                assert isinstance(loc.get("message", {}).get("text"), str)
                if "physicalLocation" in loc:
                    pl = loc["physicalLocation"]
                    assert pl["artifactLocation"]["uri"]
                    assert pl["region"]["startLine"] >= 1
```

**Modified structure (current working tree, lines 79–89):**
```python
    for flow in res["codeFlows"]:
        assert isinstance(flow.get("threadFlows"), list) and flow["threadFlows"]
        for tf in flow["threadFlows"]:
            assert tf["locations"]
        for tfl in tf["locations"]:              # 8sp — SIBLING of `for tf`, inside `for flow`
            loc = tfl["location"]
            assert isinstance(loc.get("message", {}).get("text"), str)
            if "physicalLocation" in loc:
                pl = loc["physicalLocation"]
                assert pl["artifactLocation"]["uri"]
                assert pl["region"]["startLine"] >= 1
```

**Exact unified diff (verbatim `git diff -- tests/test_sarif_codeflows.py`, hunk 1 of 2):**
```diff
@@ -80,10 +80,42 @@ def test_codeflow_structure_is_sarif_2_1_0_shaped():
         assert isinstance(flow.get("threadFlows"), list) and flow["threadFlows"]
         for tf in flow["threadFlows"]:
             assert tf["locations"]
-            for tfl in tf["locations"]:
-                loc = tfl["location"]
-                assert isinstance(loc.get("message", {}).get("text"), str)
-                if "physicalLocation" in loc:
-                    pl = loc["physicalLocation"]
-                    assert pl["artifactLocation"]["uri"]
-                    assert pl["region"]["startLine"] >= 1
+        for tfl in tf["locations"]:
+            loc = tfl["location"]
+            assert isinstance(loc.get("message", {}).get("text"), str)
+            if "physicalLocation" in loc:
+                pl = loc["physicalLocation"]
+                assert pl["artifactLocation"]["uri"]
+                assert pl["region"]["startLine"] >= 1
```
(Hunk 2 = the additive uid-test section; legitimate.)

**Why this weakens coverage:** the `for tfl` block moved out of the `for tf in flow["threadFlows"]` loop. It now runs ONCE per codeFlow, iterating the leaked loop variable `tf` — i.e., only the **last** threadFlow's locations are structurally validated. With ≥2 threadFlows in one codeFlow, all but the last escape validation entirely.

**Contract clauses violated:** §6.1 Tier-1 #9 — "Required tests: runs green post-migration; **existing asserts untouched**"; §7.2 test-impact row — "tests/test_sarif_codeflows.py gains additive uid-key assertions, **legacy asserts byte-unchanged**"; §10 Wave 1 scope — "**zero legacy change**". The diff also leaves a now-false banner comment in the file ("ADDITIVE only: every legacy assertion above is byte-unchanged").

**Why green tests do not clear it:** (a) the criterion is byte/semantic preservation of legacy asserts — an independent compliance property, not a runtime outcome; (b) current fixtures exercise exactly one threadFlow per codeFlow (`reporting/sarif_export.py::_code_flows` emits `[{"threadFlows": [{...}]}]`), so the weakened assertion is never *observably* different today — the suite cannot detect the loss. **Scenarios that can fail to expose the weakened assertion:** any multi-threadFlow codeFlow (≥2 threadFlows per flow), e.g., a future `_code_flows` change aggregating multiple chains, or externally supplied SARIF fixtures — the structural test would silently validate only the final threadFlow.

**Owner action required:** separately authorize the correction (byte-restore the 7-line block to its 12/16-space nested form from `0da0d80`, and make the banner comment truthful), then independent validation and Wave-1 re-gate. This task performed **no repair, no test addition, no fixture change, no staging/commit**.

## 11. T10 review **[V]**

Diff verified: exactly the contract-disclosed inversion (§7.2). `test_t10_sarif_uid_key_presence_pin` pins **both directions** — uid-bearing finding → `rsecopsxFindingUid/v1` present and equal to the JSON uid (positive); uid-less finding → key absent, `"rsecopsxFindingUid" not in repr(sarif)` (negative = the historical behavior, preserved). Legacy `primaryLocationLineHash` assert retained verbatim in both directions. No detection breadth change beyond the contract; nothing weakened.

## 12. Webhook compatibility review **[V]**

- Existing fields: all 11 retained in `_WEBHOOK_FINDING_FIELDS`; projection loop unchanged; values unchanged (retained legacy tests green).
- `finding_uid` additive (tuple head); absent-uid findings project exactly the legacy set (`test_webhook_projection_omits_absent_uid`).
- Projection test strengthened, not weakened: the subset pin `set(projected) <= {…}` **gained** `finding_uid` (expansion covering the new field); no assertion removed or edited otherwise. Only other edit = docstring v1→v2.
- Legacy consumers: field-level consumers that ignore unknown fields are unaffected; a consumer hard-pinning `schema == "rsecopsx.findings-webhook/v1"` sees the bump — that is the contract-mandated disclosure (§6.1 #3 "additive field + disclosed schema version bump").
- No unrelated schema changes.
- **Verdict: COMPATIBLE (additive), with the disclosed v1→v2 string transition as the single visible change.**

## 13. SARIF UID review **[V]**

- `rsecopsxFindingUid/v1` emitted only when the finding carries a non-empty `finding_uid`; value copied verbatim from the payload — **no fabricated UID** (sole generator remains `core/finding_identity.py`, untouched).
- Legacy `primaryLocationLineHash` formula and values byte-identical (T10 legacy direction; `test_g3_legacy_key_byte_identical_with_uid_present`; codeFlows-compat test).
- Deterministic / cross-build consistent: `test_g1_*`, `test_uid_key_stable_across_builds_with_codeflows`.
- Malformed uids: emitted verbatim, surfaced by AUD-S03 — never repaired consumer-side.
- CodeFlows output behavior unchanged by the uid key (additive test asserts fingerprint equality with/without flows). **F-W1-1 is not resolved by these passing tests** — it concerns the legacy structural test's own semantics (§10).

## 14. B8 absence-tolerance review **[V/I/U]** (contract §3 / §3.4)

Implementation under review: AUD-S03 — malformed flagged; duplicates flagged (R-7); SARIF↔payload drift flagged both ways; **absent/None/empty uid tolerated**.

1. **Is missing-UID fall-through explicitly permitted?** Only for consumers (§3.4 row 1: "fall through… no crash, no fabrication"). §3.4/§3.6 name **only malformed** as B8's surfaced class; Tier-1 #6's "uid format … on every finding" admits a strict reading that would also flag missing uids — in tension with the same row's "B8 clean on standing `data/outputs` artifacts" (17 artifacts, 0 uids). **Genuine ambiguity (F-W1-3).**
2. **Is malformed reliably surfaced?** Yes — non-empty uid failing `^b3id1-[0-9a-f]{32}$` → flagged (plus SARIF-side drift flags). Whitespace-only values count as missing per §3.4. [V]
3. **Are legacy and new artifacts distinguishable?** **No [U]** — the gate cannot date artifacts; tolerance is uniform. Mitigation: uids are minted at exactly one pipeline site, so pipeline outputs always carry them; Wave-2 G13/N-tests will pin survival.
4. **Can missing uids bypass the control?** **Yes (residual risk) [U]** — a wholly uid-less artifact pair passes format/dupe checks vacuously (SARIF drift still binds when one side has keys).
5. **Is the standing-artifact acceptance condition satisfied?** Tolerant reading: **yes [V]** (`test_b8_clean_on_standing_artifacts` sweeps all 17 standing artifacts + SARIFs clean, in retained evidence). Strict reading: **no** — every standing finding would flag, making the contract's own acceptance item unsatisfiable.
6. **Do tests adequately cover the behavior?** Implemented semantics: yes (malformed / duplicate / drift / mixed-clean / standing sweep / full-gate accept+reject). Not covered: artifact-age discrimination (unimplementable as designed).

**Ambiguity documented; no code or contract changed. Owner ruling requested (F-W1-3): confirm the tolerant reading, or mandate strict mode and re-scope the standing-artifact acceptance item.**

## 15. Requirement-to-test traceability **[V]**

| Contract requirement | Source file | Test node IDs | Evidence | Result |
|---|---|---|---|---|
| SARIF UID extension (§7.1, Tier-1 #1) | `reporting/sarif_export.py` | `test_finding_identity_phase_b.py::test_g3_uid_key_present_and_equals_json_uid`, `::test_g3_missing_uid_key_absent_never_fabricated`, `::test_g3_legacy_key_byte_identical_with_uid_present`; `test_sarif_codeflows.py::test_uid_key_present_and_equal_to_json_uid`, `::test_uid_key_absent_for_legacy_findings_never_fabricated`, `::test_uid_key_stable_across_builds_with_codeflows`; `test_finding_identity.py::test_t10_sarif_uid_key_presence_pin` | `wave1_targeted_59.log` + full regression | **PASS** |
| Webhook UID (§6.1 #3) | `reporting/webhook_export.py` | `test_finding_identity_phase_b.py::test_webhook_projection_carries_finding_uid_additively`, `::test_webhook_projection_omits_absent_uid`; `test_phase5_webhook_export.py` (module) | same | **PASS** (bump disclosed) |
| B8 UID validation (§6.1 #6, R-7) | `tools/report_audit.py` (AUD-S03) | `test_b8_duplicate_uid_flagged_r7`, `::test_b8_clean_on_uid_bearing_and_legacy_rows`, `::test_b8_full_gate_rejects_duplicate_uid`, `::test_b8_full_gate_accepts_clean_uids`, `::test_b8_clean_on_standing_artifacts`, `::test_g3_malformed_uid_flagged_by_b8_not_repaired`, `::test_g3_sarif_agreement_mismatch_flagged`, `::test_g3_sarif_agreement_ok_when_keys_match` | same | **PASS as implemented** — semantics open (F-W1-3) |
| T10 behavior (§7.2) | `tests/test_finding_identity.py` | `::test_t10_sarif_uid_key_presence_pin` | same | **PASS** (both directions) |
| CodeFlows assertions (§6.1 #9, §7.2) | `tests/test_sarif_codeflows.py` | 3 additive + 5 legacy (F-W1-1 site: `::test_codeflow_structure_is_sarif_2_1_0_shaped`) | same | **FAIL — "legacy asserts byte-unchanged" breached (F-W1-1)**; additive half PASS |
| Deterministic output (G1) | `core/finding_identity.py` (untouched) | `test_g1_uid_multiset_identical_across_repeats`, `::test_g1_perturbation_changes_only_the_edited_finding`; `test_t115_deterministic_output.py` | same | **PASS** (unit level) |

**Uncovered:** standing-corpus G1/G3 comparisons against baseline artifacts `05_repeat_scan.json` / `09_sarif_snapshot.json` — **G-W1-1 [U]** (not executed; carried as a coverage gap).

## 16. Protected evidence integrity **[V]**

| Item | sha256 | Status |
|---|---|---|
| `data/.vuln_cache.json` | `ad35c9cea30e984e3a67afaabee0a37176812c8b829e5c824864f932e5152fe6` | unchanged (PRE==POST, mtime pre-run) |
| `audit_output/SAST_OVERNIGHT_EXECUTION_REPORT.md` | `7b7f3738dc1149e46eb04751cff5534ef186d003252b4535a14126e7ab55451e` | unchanged |
| Contract | `8feae873…905239` | unchanged |
| Authorization record | `74f80518…cbfc5fd9a` | unchanged |
| Frozen pin | `9d7aa226…682759` | unchanged (PRE==POST) |
| Baseline evidence (`b3id_phase_b_baseline*/`) | — | nothing overwritten/deleted; additions only (wave1 logs, wrapper copy, pin proof `untagged`) |

Ignored `reports/`, `quarantine/`, `backup/` untouched. V11 never accessed.

## 17. Git-state verification **[V]**

HEAD `0da0d80` on `feature/r2-multiecosystem-graph`; Phase A commit present in history; staged empty; 8 tracked mods = 2 protected + 6 authorized Wave-1 files; stash `stash@{0}` intact; **no commit/push/reset/rebase/merge/clean/history rewriting in this task or since the regression**; `tests/test_sarif_codeflows.py` remains in its as-delivered (defective) state — F-W1-1 verified unrepaired at task end.

## 18. Known limitations **[V/U]**

| ID | Summary | State |
|---|---|---|
| **F-W1-1** | legacy codeFlows test semantically weakened (loop demotion) — contract compliance failure | **BLOCKING, verified, unrepaired** (owner-authorized correction required) |
| **F-W1-2** | new failure `test_walk_10k_file_tree_is_fast` (4.52s>3.0s) | **Unresolved** — environmental-class evidence, not classified on timing alone; disposition requested |
| **F-W1-3** | B8 missing-uid semantics (tolerant vs strict) | **Ambiguous** — owner ruling requested; residual bypass risk documented |
| **G-W1-1** | standing-corpus G1/G3 artifact comparisons not executed | coverage gap |
| F-W1-5 | task quotation erratum (`cbcf5`/`cbfc5`); actual hash recorded | resolved as erratum |
| F-W1-6 | exit-code capture deviation (compound `; tail`); targeted exit codes derived from summaries; pin proof tag "untagged" | disclosed process limitation |
| F-W1-4 | contract Test-4 inventory calls `test_prompt` "pytest-collected"; it is fixture text in a script-style file | disclosure only |

## 19. Final Wave 1 verdict

### **C. REVIEW REQUIRED — WAVE 1 NOT ACCEPTED**

Trigger mapping (task §12): (1) **F-W1-1 remains unresolved** — verified blocking defect, repair reserved to separate owner authorization; (2) **mandatory contract criterion not satisfied** — "legacy asserts byte-unchanged" (§6.1 #9 / §7.2); (3) **B8 semantics ambiguous** — F-W1-3; (4) **a new failure remains unexplained** — F-W1-2; (5) **regression evidence incomplete at the margins** — G-W1-1 + the exit-code capture caveat. Every REVIEW-REQUIRED condition applies. Per the explicit prohibition, PASS and PASS WITH DOCUMENTED LIMITATIONS are not issuable while F-W1-1 stands.

Taxonomy note [I]: under the prior task's wording ("mandatory acceptance criterion fails") this state was labeled D; under this task's definitions the operative label is C because the established defect is documented-but-disposition-pending (repair authority explicitly reserved to the owner) and no runtime implementation regression is established. The owner may re-label to D upon ruling the defect material on establishment alone.

## 20. Explicit Wave 2 (and Wave 3) hold

**Wave 2 implementation has NOT started.** The ten consumer-chain sites, `evidence_adapter` linkage, `_deterministic_finding_id`, R-6/R-7 linkage, and Wave-2 tests are unmodified. Reconnaissance is retained read-only. **Wave 3 also remains on hold** per this task. **Wave 4 VEX remains unauthorized.** F-W1-1 was not repaired; no test was modified, weakened, removed, or skipped; no code or contract changed in this task.

## 21. Evidence manifest (SHA-256) **[V]**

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
| `audit_output/B3_ID_PHASE_B_WAVE_1_GATE_REPORT_superseded_05d7b5c8.md` (prior issuance, preserved) | `05d7b5c8791fc712f704ff06035a46cd70001a034cde87720766eb74fb23b87d` | 29,302 B |
| Baseline compare refs (unchanged): `03_skip_identities.log`, `02_failures_short_tb.log` | per `b3id_phase_b_baseline_normalized/` manifest | — |

Referenced in-tree: the Wave-1 working-tree diff (git, vs `0da0d80`) and `tests/test_finding_identity_phase_b.py` (new file).

---

*This report documents and requests disposition; it authorizes nothing. Required owner decisions: F-W1-1 correction authorization, F-W1-2 disposition, F-W1-3 B8 ruling (and optionally G-W1-1 execution). Wave 2/3 held (§20).*
