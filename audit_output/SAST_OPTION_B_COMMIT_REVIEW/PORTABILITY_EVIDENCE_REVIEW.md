# PORTABILITY_EVIDENCE_REVIEW.md — Option B Commit-Scope Review (Phase 5)

**Reviewer mode:** Strictly read-only. Reconciliation of the fresh-clone portability evidence.
**Repo:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` @ `b42316c` · **Isolated repo:** `C:\Users\janan\AppData\Local\Temp\sast_optb_freshclone\repo`
**Date:** 2026-11-18
**Evidence source:** `audit_output/SAST_OPTION_B_FRESH_CLONE_VALIDATION/` (read-only review of these artifacts).

---

## 1. Verdict

**Phase 5 — Portability Evidence: ACCEPTED (coherent and reconciled).**

Counts reconcile exactly, every skip binds 1:1 to a specific artifact-specific reason, both marker mechanics are proven on real absent/present environments, and the one failure (t118 self-SBOM drift) is proven pre-existing on a pristine baseline clone — independent of Option B. No misleading passes; the one honest content-failure in the present-path proof is correctly interpreted.

---

## 2. Count reconciliation

| Category | Collected | Passed | Failed | Skipped | Exit | Reviewer check |
|---|---:|---:|---:|---:|---:|---|
| Portable fixture contract (isolated) | 14 | 14 | 0 | 0 | 0 | ✅ matches `PORTABLE_TEST_RESULTS.txt` (`14 passed … EXIT=0`) |
| Authentic-history tests (isolated) | 114 | 101 | 0 | 13 | 0 | ✅ 101+13 = 114; matches `VALIDATION_SUMMARY.md` |
| Adjacent regressions (isolated) | 56 | 54 | 1 (t118) | 1 (quarantine-manifest) | 1 | ✅ 54+1+1 = 56; `1 failed, 54 passed, 1 skipped` |

**Reconciles.** No unexplained count drift. The 13 authentic skips are exactly the 13 `requires_prod_tree`-marked tests from Phase 3.

---

## 3. Skip-reason binding (13 skips, 1:1)

Every skipped test was run individually in the isolated repo and bound to its exact reason. Reviewer re-walked `AUTHENTIC_HISTORY_SKIP_RESULTS.txt`:

| # | Test | Bound reason (source line) | Artifact |
|---|---|---|---|
| 1 | `test_g035_is_recorded_as_measured_closed_with_before_and_after` | conftest.py:105 (marker skip) | `reports/gap_register.json` |
| 2 | `test_g035_closure_ledger_entry_names_every_root_cause_involved` | conftest.py:105 | `reports/gap_register.json` |
| 3 | `test_g035_scoping_decision_is_recorded_not_silently_dropped` | conftest.py:105 | `reports/gap_register.json` |
| 4 | `test_new_rows_added_alongside_this_phase_keep_the_register_schema` | conftest.py:105 | `reports/gap_register.json` |
| 5 | `test_37_register_rows_share_one_schema_and_a_closed_vocabulary` | conftest.py:105 | `reports/gap_register.json` |
| 6 | `test_38_renderer_emits_every_register_row` | conftest.py:105 | `reports/gap_register.json` |
| 7 | `test_39_closure_ledger_only_cites_defined_root_causes` | conftest.py:105 | `reports/gap_register.json` |
| 8 | `test_40_every_new_closure_is_backed_by_a_detector` | conftest.py:105 | `reports/gap_register.json` |
| 9 | `test_41_the_residual_gap_is_registered_not_absorbed_into_the_closure` | conftest.py:105 | `reports/gap_register.json` |
| 10 | `test_ship_gap_register_default_source_is_the_repo_register` | conftest.py:105 | `reports/gap_register.json` |
| 11 | `test_the_real_register_ranking_is_sane` | **inline skipif @ root_cause:238** ("gap register absent") | `reports/gap_register.json` |
| 12 | `test_quarantine_manifest_records_every_move` | conftest.py:105 | `quarantine/MANIFEST.txt` |
| 13 | `test_backup_copies_are_excluded` | conftest.py:105 | `backup/` |

**Binding quality:** All 13 reasons are **artifact-specific** (each names the exact missing file). No generic reason conceals a failure. Breakdown: 10× `reports/gap_register.json` via conftest marker, 1× `reports/gap_register.json` via pre-existing inline skipif (belt-and-braces marker M10 sits behind it and would also have fired — the inline skipif pre-empts with its own reason, which is correct and disclosed), 1× `quarantine/MANIFEST.txt`, 1× `backup/`. **1:1 confirmed.**

---

## 4. Marker mechanics (both paths proven on real environments)

| Path | Environment | Result | Interpretation | Reviewer verdict |
|---|---|---|---|---|
| **Absent** (`MARKER_ABSENT_ARTIFACT_TEST.txt`) | Isolated clone, `reports/` absent | Marked probe **SKIPPED** with exact reason (`conftest.py:105`); unmarked control **PASSED** | Marker gates on artifact absence with a specific reason; control proves collection itself is healthy | ✅ Correct |
| **Present** (`MARKER_PRESENT_ARTIFACT_TEST.txt`) | Isolated clone + controlled minimal `reports/gap_register.json` (distinct hash `e39c0780…`, NOT the V11-derived file) | Marked probe **PASSED** (body ran); real marked test `test_39` **FAILED** on synthetic content (`closure ledger is empty`) | Marker **permits execution** when artifact exists; body then honestly fails on content that lacks authentic closure rows | ✅ Correct — **no misleading pass**; content validity is the body's contract, correctly separated from the marker's gate |

**Assessment:** The two-path proof is methodologically sound. Using a *distinct* controlled fixture (hash-proven different from the V11-derived register) for the present-path avoids contaminating the proof with authentic data. The present-path "failure" is the desired honest outcome (a marker must not force a green on wrong content).

---

## 5. t118 self-SBOM drift — pre-existing, not an Option B regression

| Check | Result |
|---|---|
| Symptom | `test_check_passes_fresh` FAILS in fresh clones: `self-sbom drift: supplychain/rsecopsx_sbom.json differs from a fresh generation` |
| Mechanism | `core.autocrlf=true` converts committed LF `supplychain/rsecopsx_sbom.json` to CRLF on checkout; `tools/emit_self_sbom.py` emits LF; byte-exact `--check` reports drift. Git-equivalent content. |
| **Baseline proof** | A **second pristine clone at `b42316c` with ZERO Option B changes** exhibits the **identical** failure (`1 failed, 12 passed`). |
| Option B causal link | **NONE** — no Option B file touches `supplychain/` or the emitter. |
| Why it passes in active worktree | Working-tree bytes were previously regenerated in place there. |
| **Verdict** | ✅ **Pre-existing portability limitation** (byte-exact self-SBOM check under autocrlf checkouts). Must remain **disclosed** as a limitation, not counted as an Option B defect. |

---

## 6. Protected-fixture absence (fresh-clone claim boundary)

`PROTECTED_FIXTURE_ABSENCE_CHECK.json` verifies from **inside** the isolated repo that all three protected groups are absent:
- `reports/` — exists: false, tracked_entries: 0
- `quarantine/` — exists: false, tracked_entries: 0
- `backup/` — exists: false, tracked_entries: 0
- `all_absent: true` ✓

**Claim boundary honored:** The fresh-clone pass claim rests only on tests run in the isolated repo where the protected groups were verified absent. No test in that run had access to the active repository's fixtures. This is the correct evidentiary basis.

---

## 7. Deviations noted (from `VALIDATION_SUMMARY.md` §3) — reviewer acknowledgement

1. **Annotation corrections mid-validation (disclosed).** 7 wrong `artifact=` strings (`backup/` → `reports/gap_register.json`) + 2 added markers (`test_37`/`test_38`) were applied to both trees during validation. **Marker logic (`conftest.py`) NOT modified** (hash-verified). These corrections are exactly what this commit-review assesses (Phase 3). Reviewer note: the corrections were the right fix but strict §5 protocol required stopping for authorization first — this is a **process deviation to disclose**, not a technical defect.
2. **t118 pre-existing** — see §5.
3. **Check-quality fix during §3** — two validation-script checks refined for markdown normalization / provenance-doc path-naming; no fixture content changed to pass a check. Reviewer: acceptable (see SYNTHETIC_FIXTURE_REVIEW §5).
4. Controlled present-path fixture + probe live in isolated repo only (disposable).
5. Real absent environment (isolated clone) used, superseding earlier `os.stat` hook simulation — correct choice.
6. Not run (boundaries): full suite, V11-touching (none), network (none), Rust-conditional bodies, official SARIF schema. Reasonable scope boundaries for a portability gate.

---

## 8. Findings

- **F-P5-1 (Info / process):** Annotation corrections were applied mid-validation without the stop-for-authorization step strict §5 required. Technically correct and disclosed; recommend recording in the final verdict as a disclosed process deviation. **Not a blocker.**
- **F-P5-2 (Limitation / pre-existing):** t118 self-SBOM byte-exact check fails under autocrlf fresh clones. Pre-existing (baseline-proven). **Not a blocker; must remain disclosed.**

No defects in the portability evidence itself. Counts, bindings, and proofs are internally consistent.
