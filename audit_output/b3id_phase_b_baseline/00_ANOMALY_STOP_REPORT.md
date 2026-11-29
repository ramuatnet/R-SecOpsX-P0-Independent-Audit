# B3-ID Phase B Baseline Capture — ANOMALY STOP REPORT (owner condition 8)

**Date:** 2026-11-19
**Trigger:** owner condition 8 — "If any unexplained failure, unexpected identity difference, protected-file change, repository-state change, or procedure deviation occurs, STOP and provide the evidence for owner review. Do not silently repair or rerun around the discrepancy."
**Status:** **CAPTURE STOPPED** at procedure 2a. Runs 2b/3 and instrument procedures 5–11 were NOT executed. No rerun, no repair, no state modification.

---

## 1. What was executed before the STOP

| Procedure | Artifact | Status |
|---|---|---|
| 1 — tool versions | `01_tool_versions.txt` | DONE |
| 4 — protected hashes (PRE) | `04_protected_hashes.txt` | DONE |
| 12 — git-state snapshot (START) | `12_git_state.txt` | DONE |
| 14 — environment | `14_environment.txt` | DONE |
| 2a — full suite (`python -m pytest -q -rf`) | `02_failure_summary.log` (complete output, 4,827.72s = 1:20:27) | DONE — **anomaly found** |
| 2b — tracebacks (`--tb=short`) | — | NOT RUN (stopped) |
| 3 — skip identities (`-rs`) | — | NOT RUN (stopped) |
| 5–11 — instrument captures | — | NOT RUN (stopped) |
| F-1 RECONCILIATION.md | — | NOT PRODUCED (only one suite run completed) |
| 4-POST / 12-END | — | NOT RUN (stopped; see §4 for the spot state checks taken as evidence) |

Note: 2a's log contains full default-style tracebacks of every failure (pytest prints the FAILURES section regardless of `-q`), so failure evidence is complete despite 2b not running.

## 2. Run 2a result and identity classification

**`5 failed, 5220 passed, 74 skipped in 4827.72s (1:20:27)`**

| # | Failure identity | Documented baseline? | Class |
|---|---|---|---|
| 1 | `tests/test_corpus_fp_closure_20261022.py::test_sca_family_scores_zero_false_positives` | **NO — NEW** | unexplained |
| 2 | `tests/test_corpus_replay.py::test_emitter_check_passes_on_committed_artifacts` | YES (pre-existing SCA/corpus) | expected |
| 3 | `tests/test_supply_chain_trust_signals.py::test_package_release_date_still_counts_as_freshness` | YES (pre-existing SCA) | expected |
| 4 | `tests/test_supply_chain_trust_signals.py::test_looks_recent_ignores_missing_and_advisory_dates` | YES (pre-existing SCA) | expected |
| 5 | `tests/test_v02_normalizer_comparator.py::test_the_committed_corpus_is_measurable` | **NO — NEW** | unexplained |

- Total tests 5,225 = the documented population (5,222 + 3 = 5,225); no tests missing; exactly 2 moved pass→fail versus the documented post-Phase-A identity set.
- `test_redos_budget.py::test_fr3_s2_one_spinner_thread_envelope` (R-FR3-2 flake): **PASSED this run** — within the documented ±1 flake variance (owner condition 7 satisfied).
- **Trigger:** the two NEW identities above = "unexplained failure / unexpected identity difference" → condition 8 STOP.

## 3. Discrepancy evidence (from `02_failure_summary.log`)

**NEW identity #1** — `test_sca_family_scores_zero_false_positives` (asserts zero false positives across SCA family fixtures):
```
assert d["fp"] == 0, (d["fixture"], d["extra"])
E   AssertionError: ('pom.xml', [{'cwe': None, 'line': None, 'rule_id': 'GHSA-h383-gmxw-35v2', 'severity': 'Medium'}])
E   assert 1 == 0
```
A maven `pom.xml` fixture row now carries advisory match `GHSA-h383-gmxw-35v2` (Medium; cwe/line None) counted as a false positive.

**NEW identity #2** — `test_the_committed_corpus_is_measurable` (V0.2 committed-corpus measurement; SCA-VULN-DEP anchored to OSV "is the one family with an external authority, so it is the one that must hold"):
```
assert result["by_rule"]["SCA-VULN-DEP"]["recall"] == 1.0
E   assert 0.9482758620689655 == 1.0
```
SCA recall dropped from 1.0 to ≈0.948 ("aggregating 87 comparisons").

Both failures sit in the SCA advisory/measurement layer and depend on external advisory data (OSV/GHSA) and the live vulnerability cache.

## 4. State checks at STOP (evidence, read-only)

| Check | Result |
|---|---|
| Repository state | UNCHANGED — HEAD `aa4e2be`, branch `feature/r2-multiecosystem-graph`, staged empty, tracked mods exactly the 4 pre-existing |
| Protected `audit_output/SAST_OVERNIGHT_EXECUTION_REPORT.md` | UNCHANGED — sha256 `7b7f3738dc1149e4…` (matches PRE) |
| Protected `data/.vuln_cache.json` | CHANGED during the run: `7f6c2260a65d7321…` (PRE) → `ad35c9cea30e984e…` — the **documented inherent test-run churn** class (approved request §6 anticipated exactly this; recorded via pre/post hashes). No direct modification by the capture. |
| Approved contract anchor | UNCHANGED — `8feae8737f28a3d1…` (92,556 B) |
| Working tree / untracked evidence | preserved; only the baseline evidence directory was created |

## 5. Unverified hypotheses (NOT investigated — owner decision required)

- **H1 (most consistent with evidence):** SCA advisory-data drift / cache-state dependence — a live advisory match (`GHSA-h383-gmxw-35v2` on maven pom.xml) and an SCA recall drop (0.948) both point at external advisory data (OSV/GHSA) or the churned vuln cache (`data/.vuln_cache.json` 23 MB live cache) differing from the state in which the documented baseline identity set was measured. The two tests are data-freshness-sensitive, not identity/pipeline tests.
- **H2:** environment/network nondeterminism of the same class as the previously documented schema-fetch/flipper issue.
- **Ruled out by state checks:** repository-state change, protected overnight-report change, contract mutation, source/test modification by the capture.

## 6. Options for owner decision (none executed)

1. **Classify + continue:** accept the two identities as environment/advisory-data-dependent baseline facts (recorded here), and authorize resuming the capture (2b, 3, 5–11, F-1 reconciliation) against this amended baseline identity set.
2. **Investigate first:** authorize a read-only root-cause probe (advisory row provenance; cache pre/post content diff; whether a cache normalization/restore reproduces the documented 3-identity set), then re-decide.
3. **Normalize state and rerun 2a:** if the owner attributes the failures to cache/external drift, authorize restoring a defined cache state and re-running 2a as the baseline of record (explicitly a rerun decision — condition 8 forbids doing this silently).

## 7. Compliance statement

- No test/source/script/contract modification occurred.
- No rerun or repair-around was attempted.
- Procedures beyond 2a were halted immediately upon identity classification.
- All raw evidence (`02_failure_summary.log` complete, before-state captures) is preserved in this directory.
