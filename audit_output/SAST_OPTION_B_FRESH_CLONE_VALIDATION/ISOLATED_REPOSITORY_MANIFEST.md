# ISOLATED_REPOSITORY_MANIFEST.md — fresh-clone portability validation

**Date:** 2026-11-18 · **Validation-only task; no commit created; active repo untouched except the disclosed annotation corrections (see VALIDATION_SUMMARY.md §Deviations).**

## 1. Isolated repository

| Field | Value |
|---|---|
| Path | `C:\Users\janan\AppData\Local\Temp\sast_optb_freshclone\repo` (Git-Bash: `/tmp/sast_optb_freshclone/repo`) |
| Baseline | `b42316c8fc94773e34f70081a64b42b3448a2881` (local `git clone` of the active repo — tracked content only; the clone cannot carry gitignored/ignored files) |
| Clone method | `git clone --no-hardlinks <active repo>` (local disk copy; **no network**, no remote contacted) |
| Branch | `feature/r2-multiecosystem-graph` |
| Working state | 0 dirty entries at clone; Option B patch + new files applied on top |

## 2. Exact Option B files applied

**Patch** (`git apply` of the tracked-file diff, 7 files, +49/−3):
`conftest.py`, `tests/test_privacy_single_engine.py`, `tests/test_v11_dead_code_guard.py`, `tests/test_v11_g035_framework_taint.py`, `tests/test_v11_p0_owasp_aibom_conformance.py`, `tests/test_v11_report_validation_fixes.py`, `tests/test_v11_root_cause_priority.py`

**New files copied** (8 fixture files + 1 test module):
`tests/fixtures/prod_tree/{FIXTURE_PROVENANCE.md, fixture_manifest.json, gap_register/synthetic_gap_register.json, quarantine/MANIFEST-SYNTHETIC.txt, quarantine/synthetic_moved_module_a.py, quarantine/synthetic_moved_module_b.py, backup/synthetic_legacy_copy_a.py, backup/synthetic_legacy_copy_b.py}` + `tests/test_prod_tree_fixture_contract.py`

**Validation scaffolding added to the isolated repo only (never to the active repo):** `tests/test_marker_probe_validation.py` (§5 marker probe), `reports/gap_register.json` (§5 controlled present-path fixture — minimal, independently authored, NOT the local register). `supplychain/rsecopsx_sbom.json` was regenerated in-place during the t118 drift diagnosis (disposable clone; evidence preserved before regeneration).

## 3. Protected fixture-group absence (re-verified at clone time and again from inside)

| Group | Present in clone? | Proof |
|---|---|---|
| `reports/gap_register.json` (local V11-derived) | **ABSENT** at validation start (`PROTECTED_FIXTURE_ABSENCE_CHECK.json`, all_absent=true) | filesystem check + `git ls-files` = 0 (gitignored content cannot enter a clone) |
| `quarantine/` | **ABSENT** | same |
| `backup/` | **ABSENT** | same |

The clone contains **no copied V11-derived local fixture content**: nothing was copied from the active tree except the authorized Option B files (listed above), which are independently authored synthetic fixtures — `SYNTHETIC_FIXTURE_HASH_VALIDATION.json` proves their hashes and non-reference to local paths.

**Note (§5 evidence order):** the controlled `reports/gap_register.json` present-path fixture was created inside the isolated repo only AFTER the absent-path runs and the portable/authentic runs were captured (evidence files timestamps/headers record the order).
