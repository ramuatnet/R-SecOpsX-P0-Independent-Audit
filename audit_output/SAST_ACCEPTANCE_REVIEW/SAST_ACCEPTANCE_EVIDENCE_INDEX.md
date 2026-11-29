# SAST_ACCEPTANCE_EVIDENCE_INDEX.md — where every audit conclusion comes from

**Audit:** `audit_output/SAST_ACCEPTANCE_REVIEW/` (created read-only-safe: new files only, repository's established audit_output convention) · 2026-11-18

| # | Conclusion | Primary evidence (this dir unless noted) | Method (non-mutating) |
|---|---|---|---|
| 1 | Branch/HEAD/ancestry; `6a07066` ancestor; HEAD `b42316c` = `2603e58` + closure commit | §1 of `SAST_ACCEPTANCE_AUDIT.md`; `git rev-parse/merge-base/log` | git read-only |
| 2 | Worktree NOT clean (1 tracked-modified cache slot), staged empty, stash 1 preserved | §1; `git status/ stash list` | git read-only |
| 3 | 12 commits, 0 merges; per-commit scope table; cache in zero commits; self-sbom = INCIDENTAL | `SAST_COMMIT_SCOPE.csv` (from `git log --numstat --name-status`); `phase_b_commit_scopes.txt` | git read-only |
| 4 | Baseline/final counts exact (27/5,089/66/5,182 and 3/5,127/74/5,204) | `SAST_TEST_RECONCILIATION.csv`; the two preserved logs (`audit_output/overnight_nov17/regression/full_run.log`, `sast_overnight_2026-11-17T22-26-46/final_regression2.log`) | log inspection (no suite re-run) |
| 5 | 3 remaining failures by exact identity, unchanged from baseline | FAILED-line grep in both logs | log inspection |
| 6 | Zero new failures | final FAILED list == 3 SCA-class identities | log inspection |
| 7 | Skip reconciliation COMPLETE: +10 Rust relocations; −2 resumed tests identified (`test_ship_gap_register_default_source_is_the_repo_register`, `test_the_real_register_ranking_is_sane`) | skip sites (`:461`, `:238`) + live module runs (35 passed/0 skipped) | focused pytest, `-p no:cacheprovider` |
| 8 | Marker enforcement + conditional execution | `SAST_ACCEPTANCE_AUDIT.md` §6-E2; conftest hook live-probed (unregistered → UsageError) | in-process probe (no repo writes) |
| 9 | Dead-code gate: 0 dead live tree; detection still proven | live `audit(REPO)` + existing scratch-tree tests | in-process (read-only walk) |
| 10 | PHP migration: 9 IDs, 9/9 pattern parity, kill switch 183/181 vs 174/172, sink count 15 | `c1_php_yaml/*.json` (campaign evidence) + live probes + `test_rule_format_v1`/`test_php_webshell_rules` | subprocess + focused pytest |
| 11 | SARIF codeFlows: no invented locations; identity stable; official-schema validation UNVERIFIED (no vendored schema — `ls schemas/` = 0 sarif entries) | `test_sarif_codeflows.py` (5/5) + source inspection | focused pytest |
| 12 | Scoring wire: verbatim rows, deterministic, no placeholders | `test_scoring_payload_wire.py` (5/5) + T-115 18/18 (preserved run) | focused pytest |
| 13 | Recall invariants + NOT_MEASURED | `test_ground_truth_invariants.py` (4/4) | focused pytest |
| 14 | Audit gate AUD-S01/S02 fail-closed; 0 violations on 17 real artifacts | `test_report_audit_gate.py` (7/7) + campaign live run (preserved in §6) | focused pytest |
| 15 | Self-scan exclusion: both unions agree; guard functional | `test_v11_self_scan_exclusions.py` (8/8) | focused pytest |
| 16 | Inventory: 55 unique IDs, 0 empty cells, totals 25/18/7/2/1/2 = 55 | `SAST_INVENTORY_RECONCILIATION.csv` (recounted from the CSV) | csv parse |
| 17 | New-test count = 22 (claim said 23) | added-`def test_` numstat + collected delta 5,204−5,182 | git read-only |
| 18 | V11 fixtures: gitignored, commit-inert, disclosed, required by tests, non-portable | `SAST_BOUNDARY_DEVIATIONS.md` D-1; `git check-ignore -v`/`git ls-files`; 24 test references | git read-only + file counts |

**Checks recorded NOT_VERIFIED:** official SARIF 2.1.0 schema validation (no local schema); Rust-conditional test bodies on this host (extension absent); V11-side byte provenance (V11 access prohibited by this audit).

**Repository left exactly as found:** this audit wrote only new files under `audit_output/SAST_ACCEPTANCE_REVIEW/`; no tracked file, ignored fixture, cache, stash entry, or prior evidence was modified, moved, or deleted; no V11 access of any kind.

**VERDICT: ACCEPT_WITH_REVISIONS** (conditions in `SAST_ACCEPTANCE_AUDIT.md` §11).
