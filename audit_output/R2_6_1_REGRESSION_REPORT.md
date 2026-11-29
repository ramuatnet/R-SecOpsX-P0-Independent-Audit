# R2.6.1 — Regression and Compatibility Report

**Date:** 2026-11-15 · Branch `fix/r261-gradle-n-marker` (post-fix working tree, single bounded commit)

## 1. Controlled gate sequence (mandate §8)

| # | Gate | Command / suite | Result |
|---|---|---|---|
| 1 | New Gradle tests | `pytest tests/test_lock_graph_gradle.py` | 20/20 (8 new + 12 existing; pre-fix 8 failed/12 passed) |
| 2 | Existing Gradle suites | same module | PASS (untouched 12) |
| 3 | Common lock-graph contract tests | `tests/test_lock_graph_contract.py` | PASS (13) |
| 4 | R2.1–R2.5.1 ecosystem suites | 11 lock-graph modules + join | PASS |
| 5 | R1 + Tasks 2–4 compatibility | `test_gemfile_lock_classification`, `test_f123_remediation`, `test_dependency_intelligence_evidence`, `test_dependency_quarantine_join` | PASS |
| 6 | CycloneDX + cross-format | `test_cyclonedx_ref_resolution`, `test_cvss_cyclonedx`, `test_cvss_spdx`, `test_cvss_excel_render` | PASS |
| 7 | FND-03 span compliance | `tests/test_t14_span_layer.py` + module span usage unchanged | 7 passed / 4 failed / 11 skipped — **the 4 failures are the four registered pre-R2 baseline identities** (unchanged; `WINDOW_` span usage in gradle.py untouched) |
| 8 | npm byte-stability | double-run + canonical vs stored R2.3 artifact | **identical (67e638d8, 1928 edges)** |
| 9 | Determinism | gradle double-run on the comprehensive fixture; VERIFIED fingerprint uniqueness | identical; 4/4 unique; UNRESOLVED mint no fingerprint |
| 10 | Full regression | `python -m pytest tests/ -q --tb=no -rf` | **27 failed / 5,017 passed / 67 skipped (25:11)** |

Gate batch (items 1–6 in one run): **354 passed, 0 failures** (`6.13s`).

## 2. Full regression vs the established baseline

| Metric | Baseline (R2.5.1/R2.6) | R2.6.1 post-fix | Verdict |
|---|---|---|---|
| Passed | 5,009 | **5,017** | +8 = the 8 new Gradle tests — **reconciliation exact** (5,009 + 8 = 5,017) |
| Failed | 27 | **27** | unchanged |
| Skipped | 67 | **67** | unchanged |
| Failure identities | 27 baseline identities | **27/27 byte-identical** (`f62c7e25d16a9839`; normalized diff EMPTY) | 0 new, 0 disappeared, 0 changed |

The aggregate count alone is not the evidence: the byte-identical
normalized failure-identity set is, and none of the 27 identities
touches dependency-graph code (corpus replay, privacy, supply-chain
trust, fuzz targets, self-SBOM, dead-code CI/Guard, span layer, G035,
AIBOM conformance — all pre-R2, unchanged since R2.1).

## 3. Acceptance criteria (mandate §8)

- No new regression failure identities ✓ (diff empty)
- No unexplained disappearance of baseline failures ✓ (27/27)
- All new Gradle tests pass ✓ (8/8)
- No invented VERIFIED relationships ✓ (oracle 0 wrong/0 invented; W1
  post-fix comparison 43/43 correct)
- No npm byte-stability regression ✓ (67e638d8 canonical vs stored artifact)
- No changes to unrelated extractors ✓ (change set = gradle.py + its
  test module + its oracle only; `git diff --stat` verified)

## 4. Evidence index

| Artifact | Path |
|---|---|
| Full regression log | `r26_1/logs/phaseF_full_regression.log` |
| Failure identities (normalized) | `r26_1/logs/phaseF_failure_ids_norm.txt` (sha256 head `f62c7e25`) |
| Gate batch output | captured in-session (354 passed; `6.13s`) |
| Byte-stability + determinism | `r26_1/logs/phaseF_byte_stability_gradle_determinism.txt` |
| Post-fix synthetic re-scan + W1 checker | `r26_1/logs/postfix_synthetic_rescan.log`, `r26_1/logs/postfix_w1_check.log` |
| Oracle runs | `r26_1/logs/phaseE_oracle_postfix.txt` (exit 0), `r26_1/logs/phaseE_oracle_prefix_sensitivity.txt` (exit 1) |
| Defect reproduction at HEAD | `r26_1/logs/phaseA_repro_head.txt` |
