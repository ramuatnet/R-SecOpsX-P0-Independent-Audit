# B3-ID Phase B — Coding Authorization Request (governing contract §14, item 6)

**Status: DRAFT — AWAITING EXPLICIT OWNER SIGN-OFF. This document authorizes NOTHING by itself.**
Phase B coding may begin only after the owner issues an explicit decision message (§10) anchored to this document's sha256 as recorded at issuance.

| Field | Value |
|---|---|
| Date prepared | 2026-11-19 |
| Prepared by | independent audit agent, R-SecOpsX P0_AUDIT program |
| Workspace | `D:\Data\Code test\R-SecOpsX_P0_AUDIT` (V11 never accessed) |
| Governing contract | `audit_output/B3_ID_PHASE_B_IMPLEMENTATION_CONTRACT.md` — sha256 `8feae8737f28a3d1f9ebe6bb784a9db8bbced84ff0593d36949161d78a905239`, 92,556 B — **UNMODIFIED approval anchor; never edit** |
| Effect of sign-off | authorizes CODING only (Waves named below). Commit, FF, and push remain separately authorized acts. Wave 4 retains its pre-execution owner re-confirmation. |

---

## 0. Purpose

This record performs contract §14 item 6 ("Separate explicit owner authorization to begin coding") by **naming the approved scope, files, tests, and execution boundaries** in one signable place. It restates the contract's inventory verbatim-in-intent and changes nothing in it. Where this record and the contract differ, the contract (`8feae873…`) governs.

---

## 1. Anchor register (all recomputed at preparation)

| Artifact | sha256 | Size | Role |
|---|---|---|---|
| `audit_output/B3_ID_PHASE_B_IMPLEMENTATION_CONTRACT.md` | `8feae8737f28a3d1f9ebe6bb784a9db8bbced84ff0593d36949161d78a905239` | 92,556 B | governing contract (approved, hash-anchored) |
| `audit_output/B3_ID_PHASE_B_OWNER_AUTHORIZATION.md` | `dd61d91cd29cb7d0a59e3e3988b21476057bddd803c2025695b88a4e042efc3e` | 5,454 B | contract approval + R-6/R-7 acceptance + F-1/F-2/F-3 dispositions |
| `audit_output/B3_ID_PHASE_B_BASELINE_AUTHORIZATION_REQUEST.md` | `6365343ffa069285b12dd49e3253d863caec8c99ec6808e0748b875696152c05` | 7,882 B | 14-procedure baseline request |
| `audit_output/B3_ID_PHASE_B_NORMALIZED_BASELINE_ACCEPTANCE.md` | `3667cb6892f3f09e22f167820b8f619aaa2fb151a17fc624e458cb6dfae96726` | 15,920 B | formal baseline acceptance (2026-11-19T10:49:54Z) |
| `tests/replay/vuln_cache_pinned.json` | `9d7aa22614ce1162ba402841e9d7d0f834dbfcf9cdbd72291991172c51682759` | 122,555 B | frozen advisory pin (baseline of record) |

**Baseline of record:** frozen-pin run **2a — 3 failed / 5,222 passed / 74 skipped** (population 5,299; the 3 historical failure identities = corpus_replay emitter + supply_chain ×2), with owner-ratified variances T116 (watchdog-injection miss) and T119 (docker-daemon skip flip) and procedure 8 = PARTIAL (Rust extension not built on host). Runs 2b/3 are supplementary. Skip identities captured in run 3 (`-rs`, 75 itemized).

**Disclosed git-state delta since baseline capture:** the baseline procedure-12 snapshot recorded HEAD `aa4e2be` with the Phase A files uncommitted in the working tree. The owner separately authorized the Phase A commit on 2026-11-19: **`0da0d80`** (`feat(identity): B3-ID Phase A -- finding_uid minting + canonical sort + T1-T14 tests`, 4 files, 619 insertions, 0 deletions). Working-tree content is identical to the captured baseline state; the two protected tracked mods (`data/.vuln_cache.json`, `audit_output/SAST_OVERNIGHT_EXECUTION_REPORT.md`) remain uncommitted and untouched. Content-based baseline comparisons are unaffected; the delta is disclosed here per program policy.

---

## 2. Contract §14 authorization-sequence status

| # | Contract §14 requirement | Status |
|---|---|---|
| 1 | Owner review and approval of the contract | **DONE** — `B3_ID_PHASE_B_OWNER_AUTHORIZATION.md` (contract approved as governing doc, hash anchor `8feae873…`) |
| 2 | Explicit acceptance of binding R-6 and R-7 | **DONE** — accepted as binding in the same record; reaffirmed in §7 below |
| 3 | Confirmation of implementation scope and file inventory (§6, §13) | **THIS RECORD** — confirmed upon owner sign-off of the scope/files/tests named in §3–§5 |
| 4 | Authorization to capture the fresh baseline (§9) | **DONE** — baseline authorized, captured (anomalous attempt + normalized frozen-pin reruns), evidence in `audit_output/b3id_phase_b_baseline*/` |
| 5 | Baseline review and acceptance | **DONE** — "ACCEPTED WITH DOCUMENTED OWNER RATIFICATIONS AND LIMITATIONS" (acceptance record, 19 sections) |
| 6 | Separate explicit owner authorization to begin coding | **PENDING — the purpose of this record** |

---

## 3. Scope named (authorized upon sign-off)

**Phase B objective (contract §1.1 / C-9 scope composition):** additive uid propagation to the deferred consumer surfaces + uuid5 preservation (dual-ID coexistence; generators unchanged) + ONE isolated Wave-4 VEX behavior change (gated). Legacy identity formulas are strictly additive-unchanged; dedup/group semantics frozen (§8).

Execution order is the contract's risk-monotonic **four waves** (§10). A failure in any wave cannot contaminate earlier waves.

### Wave 1 — machine-readable identity surfaces (zero legacy change)
- **Files:** `reporting/sarif_export.py` (additive `partialFingerprints["rsecopsxFindingUid/v1"]`), `tools/report_audit.py` (B8 extension: uid format `^b3id1-[0-9a-f]{32}$` + SARIF-key agreement + R-7 duplicate detection), `reporting/webhook_export.py` (additive `finding_uid` field + disclosed schema version bump).
- **Tests:** `tests/test_sarif_codeflows.py` additive uid-key assertions (legacy asserts byte-unchanged); `tests/test_finding_identity.py::test_t10` pin flip ABSENCE→PRESENCE (disclosed in-scope inversion, both directions pinned); new `tests/test_finding_identity_phase_b.py` Wave-1 portion (G1/G3/G8).
- **Gates:** G1 (stable UIDs), G3 (SARIF compat, incl. codeFlows-unchanged), G8 (cross-engine).

### Wave 2 — preference and propagation chains
- **Files (source changes):** `reporting/triage_spa.py` (uid-first in Python + JS chains), `core/evidence_adapter.py` (R-6 uid prepend), `accuracy/layer.py`, `scanner/changed_line_security.py`, `scanner/change_intelligence.py` (C-3 prepend-only chain), `scanner/pr_review_integration.py`, `scanner/security_test_generator.py`, `scanner/fix_patch_intelligence.py`, `core/attack_graph.py`, `reporting/attack_path_view.py`.
- **Files (read-only, test/documentation coverage only):** `core/finding_model.py`, `core/evidence_schema.py`, `core/v11_intelligence.py`, `analysis/dast/correlate.py`.
- **Tests:** the four linkage-test updates (§5.1, disclosed strengthening); new R6-T1..T6, R7-T1..T5, N1–N7 + N2b/N2c/N7b; `tests/test_finding_identity_phase_b.py` Wave-2 portion.
- **Gates:** G2 (per-consumer resolution matrix), G4, G5, G7, G9, G10, G12, G13.

### Wave 3 — presentation/report consumers
- **Files:** `reporting/excel_report.py` (additive `Stable ID` column), `reporting/pdf_report.py` (optional identity column — may be deferred again with disclosure).
- **Tests:** parity counts; column present; row order unchanged vs payload; layout parity recomputed.
- **Gates:** G10, G11 (deterministic reports / row-order parity).

### Wave 4 — VEX behavior change (LAST; NOT authorized by this record's default sign-off)
- **Files:** `reporting/vex_export.py` only — deterministic document id `uuid5(NAMESPACE_URL, canonical-findings-digest + release_decision)` replacing `uuid4()`; `created` stays metadata (R-B8); per-vuln CVE ids unchanged.
- **Prerequisites (contract §10 Wave 4):** Waves 1–3 green **and owner re-confirmation of the behavior change** — a separate explicit decision, obtained before `reporting/vex_export.py` is touched.
- **Tests:** two identical builds → identical document id; different findings → different id; VEX schema validity.
- **Rollback:** revert to `uuid.uuid4()` (isolated item).

---

## 4. File inventory named (contract §13; no scope expansion without review + owner authorization)

**4.1 Planned source modifications (14 required + 1 optional + 1 Wave-4-only):**
`reporting/sarif_export.py`, `tools/report_audit.py`, `reporting/webhook_export.py`, `reporting/triage_spa.py`, `core/evidence_adapter.py`, `accuracy/layer.py`, `scanner/changed_line_security.py`, `scanner/change_intelligence.py`, `scanner/pr_review_integration.py`, `scanner/security_test_generator.py`, `scanner/fix_patch_intelligence.py`, `core/attack_graph.py`, `reporting/attack_path_view.py`, `reporting/excel_report.py`, `reporting/pdf_report.py` (optional, Wave 3), `reporting/vex_export.py` (Wave 4 only).

**4.2 Planned test modifications:**
- NEW `tests/test_finding_identity_phase_b.py` (G1–G13 coverage, R6-T1..T6, R7-T1..T5, N1–N7 + N2b/N2c/N7b).
- `tests/test_finding_identity.py` — T10 pin flip (disclosed).
- `tests/test_sarif_codeflows.py` — additive uid-key assertions only.
- The four linkage tests (§5.1) — disclosed strengthening updates only.

**4.3 Read-only includes (no source change):** `core/finding_model.py` (uuid5 generator byte-unchanged), `core/evidence_schema.py` (no schema redefinition), `core/v11_intelligence.py`, `analysis/dast/correlate.py`.

**4.4 Historical non-runtime scripts — NEVER EXECUTE, retained as evidence:** `tools/patch_finding_identity_v4.py`, `tools/patch_finding_identity_v5.py`, `tools/patch_finding_identity_v6.py` (**hardcoded V11 paths — DO NOT EXECUTE**), `tools/patch_abom_ast_alias_resolution.py`, `tools/patch_abom_ast_method_resolution.py`.

**4.5 Explicit exclusions (frozen; never touched under this authorization):** everything in contract §6.3 and §13.6 — `core/finding_identity.py`, `core/deduplicator.py`, `core/analyzer.py` dedup logic, `scanner/sast.py` grouping, engine `group_key` producers, `analysis/ufib_brain.py`, `analysis/validation/parity_gate.py`, repro modules, SBOM/AI-BOM identity schemes, ticket `tkt_` domain, lock-graph/dependency/asset fingerprints, `tools/oracle_gradle.py`, and the no-identity-reference set (`jira_export.py`, `spdx_export.py`, `pr_decoration.py`, `companion_artifacts.py`, `analysis/compare_ai_benchmarks.py`).

---

## 5. Test inventory named

### 5.1 Disclosed test-impact inventory (R-6 deliverable; updates are strengthening, never weakening)

| Test | Change | Retained |
|---|---|---|
| `tests/test_v11_finding_identity_evidence_linkage_v6.py` (:19) | add uid-bearing fixture case asserting `related_finding_id == finding_uid` | existing uuid5 equality assert verbatim (historical-compat) |
| `tests/test_v11_evidence_normalization_integration_v1.py::test_normalization_attaches_canonical_evidence` (:30) | add uid-preferred case | existing `== f["finding_id"]` assert retained |
| `tests/test_v11_llm01_end_to_end_persistence_audit_v3.py` (:121-127) | `[PASS]` criterion becomes uid-preferred | uuid5-match `[PASS]` for uid-less; `[REVIEW]` mismatch signal retained |
| `tests/test_v11_real_llm_finding_traceability.py` (:38-50) | add uid-preferred equality for uid-bearing fixtures | `assert related == fid` retained; `assert fid`, `assert checked > 0` unchanged |
| `tests/test_finding_identity.py::test_t10` | SARIF uid ABSENCE pin flips to PRESENCE pin (in-scope inversion) | both directions pinned |
| `tests/test_sarif_codeflows.py` | additive uid-key assertions | legacy asserts byte-unchanged |

Rule (contract §4.4/§4.5): the four tests are **updated, never deleted, never skipped, never weakened**; each keeps linkage requirements in BOTH domains (uid-preferred + uuid5 historical).

### 5.2 New planned tests (all currently PLANNED; execute only under this authorization)

- **R6-T1..T6** (contract §4.6): uid-preferred relationships; historical uuid5 value preservation + uid-less producer behavior; mixed-version records incl. historical uuid5 reference to a dual-ID finding; missing-uid fallback; group-key-derived relationship values pass through untouched; dual-ID finding vs singular `related_finding_id` (C-4).
- **R7-T1..T5** (contract §5.3): duplicate uid on distinct findings (detect/preserve/diagnose/fail G13+B8); across files; across rules; stable re-scan NOT flagged; occurrence multiplicity NOT flagged.
- **N1, N2, N2b, N2c, N3–N7, N7b** (contract §11.2): pre-UID `main.py:3870` (uuid5 correct, incoming uid preserved, no fabrication); post-UID byte-identical uid at `main.py:3956`, `:3976`, `:1694-1695`; uuid5 semantics unchanged; determinism; no consumer-side generation (N5); conflict policy (uid wins, nothing deleted, N6); constrained line-shift distinction (N7, stability ONLY when Phase A identity tuple + ordinal stable) + ordinal-rebinding disclosure (N7b, Phase A N-2).
- **Gate coverage G1–G13** per contract §11.1 (evidence artifacts under `audit_output/b3id_phase_b_baseline/` per §11.4).

### 5.3 Full-suite acceptance criteria (contract §11.4, verbatim-in-intent)

G1–G13 green; full regression with **zero new failures** and baseline failure identities preserved (± the classified R-FR3-2 flake); **skip identities match the newly captured `-rs` baseline** (run 3, 75 skips; closes N-6); B8 clean on standing artifacts; independent review before any FF; no push.

---

## 6. Execution boundaries (binding on the implementation task)

1. **Workspace:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` only. **V11 is never accessed.**
2. **Frozen advisory pin for baseline-compared suite runs:** `RSECOPSX_LIVE_FEEDS=0` + `vulnerability_intel.CACHE_FILE` → `tests/replay/vuln_cache_pinned.json` (`9d7aa226…`) via `analysis.validation.replay._pin_advisory_state` / TEMP pytest plugin (mechanism per `audit_output/b3id_phase_b_baseline_normalized/PIN_MECHANISM.md`; write-safety: offline early-return before the sole `_save_cache`). A live-cache run is permitted only as a separately disclosed non-baseline probe.
3. **CPU-serialized pytest:** no concurrent heavy jobs during any pytest run — `tests/test_redos_budget.py::test_fr3_s2_one_spinner_thread_envelope` is timing-sensitive (R-FR3-2 environmental class).
4. **Long runs:** background execution with timeout 3000000, direct command (full suite ≈16 min frozen / ≈80 min live on this host).
5. **Protected files, never modified:** `data/.vuln_cache.json`, `audit_output/SAST_OVERNIGHT_EXECUTION_REPORT.md`, the contract (`8feae873…`), the pin file, and all existing baseline evidence (new artifacts appended; existing artifacts never edited).
6. **No commit, no FF, no push** without separate explicit authorization. This record authorizes coding only. (Phase A commit `0da0d80` was separately authorized; Phase B commits will each need their own.)
7. **Historical non-runtime scripts never executed** (§4.4).
8. **No source scope expansion** without documented review and owner authorization (contract §13).
9. **Gate discipline:** gates run in order after each wave; every gate STOP halts the wave sequence and requires a written disposition before any further wave (§8).
10. **Independent review before any FF**; failure-identity diffing on every full-suite comparison (identities, not just counts).

---

## 7. Binding conditions reaffirmed

- **R-6 (BINDING):** enumerate the linkage-test impact set (the four tests of §5.1 + T10 + `test_sarif_codeflows.py`) with disclosed assertion changes; updates are strengthening only; both uid-preferred and uuid5 historical domains stay asserted; relationship chain change confined to `core/evidence_adapter.py`; `core/evidence_schema.py` not redefined. Historical-reference **resolution remains OPEN** (no resolver exists; value preservation tested, resolution not claimed).
- **R-7 (BINDING):** a duplicate `finding_uid` on two distinct findings is an identity-assignment defect — detect it, preserve both findings, never silently merge or accept, produce an explicit diagnostic/gate failure, and **fail G13/B8 acceptance**. Occurrence multiplicity of one finding is legitimate and not flagged.
- **F-2 ordering (owner-confirmed):** standard fallback chain `finding_uid → finding_id → id → rule_id → key → positional` (per-consumer legacy tails retained byte-verbatim; the C-3 ordering nuance is closed in favor of this chain).
- **C-3 shared-constant collapse remains rejected** — distinct legacy findings must never collapse onto one identifier.

---

## 8. Stop conditions (any one halts Phase B pending written disposition)

G1: any uid change on unchanged input. G2: any consumer fabricating a `b3id1-` value or dropping a legacy field. G3: any `primaryLocationLineHash` value change or codeFlows change. G4/G5/G12: any group_key, group-set/representative, or dedup-survivor/occurrence change (§8 violation). G6: any rename-matching code appearing. G7: Phase A T6 pin break. G8: engine collapse or instability. G9: crash or nondeterminism on degenerate findings. G10: any legacy identity formula change. G11: row-order or uid divergence on identical input. G13: uid destruction at `main.py:3870` or uid loss at any of `:3956`/`:3976`/`:1694-1695`; duplicate-uid defect tolerated (R-7 violation). Wave 4: VEX schema invalidity, non-deterministic document ids. Standing: scope creep past §4; any V11 access; protected-file modification.

---

## 9. Not authorized by this record

Committing Phase B changes; FF/integration; push of any ref; Wave 4 execution (separate pre-execution re-confirmation required even under a broad sign-off); any dedup/group-semantics change (needs its own contract); historical-reference resolver work (OPEN — separate specification + authorization); rename-tolerance matching; rust-S1 fix (R-B7, out of scope); cache recovery; the carried T26/T28/T44/T45 + Layer C + here-strings backlog.

---

## 10. Owner sign-off (REQUIRED)

This request takes effect only when the owner sends an explicit decision message (a menu selection through the session UI is recorded as such a message; a pasted report or an ambiguous reply is NOT — program interaction rule):

> **Owner Decision — Phase B coding authorized.**
> Record: `audit_output/B3_ID_PHASE_B_CODING_AUTHORIZATION_REQUEST.md`, sha256 `<hash-at-issuance>`.
> Scope: **Waves 1–3 as named** *(or: Waves 1–4 as named, with Wave 4 still pausing for its pre-execution re-confirmation)*.
> Boundaries: §6 accepted as binding.

The issuance sha256 of this record is published in the session record and the program memory at the moment of delivery and must be quoted in the decision.

---

## 11. Preparation validation

1. Contract anchor recomputed at preparation: `8feae873…` exact — contract unmodified.
2. Baseline acceptance record recomputed: `3667cb68…` (15,920 B).
3. All §3/§4/§5 names transcribed from contract §6/§10/§11/§13 — no invented paths or test ids.
4. Repo state at preparation: HEAD `0da0d80` (Phase A committed, separately authorized), staged empty, protected mods = 2, stash intact, V11 untouched.
5. This request is the only file created by its preparation.
6. All tests referenced remain **PLANNED — not yet executed** under Phase B; nothing in this document claims any Phase B result.
