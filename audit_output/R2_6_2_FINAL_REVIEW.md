# R2.6.2 Final Independent Technical Review
## Gradle Constraint-Semantics Remediation · Read-Only Verification · 2026-11-15

**Verdict: `ACCEPTED_WITH_DISCLOSED_LIMITATIONS` — the remediation is technically correct, regression-safe and reproducible; **SAFE TO FAST-FORWARD** into `feature/r2-multiecosystem-graph` (integration itself remains approval-gated and was NOT performed).** Two review findings, both Low and non-blocking: a stale inline docstring (F-R2) and a pre-existing environment-sensitive flake exposed by a full-suite run (F-R3).

Every section distinguishes **[VERIFIED]** (independently reproduced by this review) from **[INHERITED]** (delivery claim inspected).

---

## 1. Executive verdict

The committed remediation (`04e4bde`) implements exactly the approved proposal: Gradle `(c)` entries are now disclosed non-dependency evidence (UNRESOLVED `GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY`, no fingerprint, both sides, `constraint_entries` tally, depth-1 reclassification), `(n)` precedence preserved, no tree matching. The defect was independently reproduced against a materialized pre-fix module (14/15 scenario checks red), the oracle is genuinely independent (no extractor import; **rejects both preserved pre-remediation payloads**) and accepts the remediated output with zero mismatches. Two independent full-regression runs at the committed state: run 2 reproduced the baseline exactly (**27/5,032/67, identities 27/27 byte-identical**); run 1 exposed one **pre-existing environment-sensitive flake** (F-R3, `test_redos_budget.py::test_5mb_minified_js_no_regex_exceeds_budget`) — unrelated to the change, passing standalone and in the second full run.

## 2. Repository integrity [VERIFIED]

| Check | Result |
|---|---|
| Branch / HEAD | `fix/r262-gradle-constraint-semantics` @ `04e4bdea6894b96f05249d49736b76b26cb31560` == expected |
| Parent | `6dc55661daa8eaf69365076ea1d9ddd7a3e8bed7` (direct) ✓ |
| Commit count | `git rev-list --count 6dc5566..HEAD` = **1** (exactly the authorized commit) |
| Inventory | **exactly the 3 authorized files** (`gradle.py` 61±, `test_lock_graph_gradle.py` +286, `oracle_gradle.py` 59±; +374/−32) — no discrepancies |
| Target branch | `feature/r2-multiecosystem-graph` still at `6dc5566…` (untouched) |
| R1 tag | `r1-validated-20261112` → `c350b0711c277bf4a08f81c3081234d13f48cbae` ✓; tag list unchanged (`v2.1` also untouched) |
| Worktree | tracked diff = `data/.vuln_cache.json` only (pre-existing runtime cache); untracked preserved; no unexpected branch/tag movement |

## 3. Extractor semantic correctness [VERIFIED]

Traced the committed implementation (`analysis/lock_graph/gradle.py`):

- **Marker detection + iterative stripping** (`_parse_node`, ~104-111): `(n)`/`(c)` detected independently; **all** trailing markers stripped in a loop — the defensive `1.0.0 (c) (n)` case cannot leave `(c)` inside the version (regression-tested).
- **Classification** (`~134-152`): `(n)` wins when both markers appear (`GRADLE_VERSION_NOT_RESOLVED`, constraint version still disclosed); pure `(c)` → node with `constraint=True`, `constraint_version=<printed>`, **`version=""`** — the constraint version is never promoted; conflict path unchanged (VERIFIED at the selected version, externally correct).
- **Edge construction**: child-side `(c)` → UNRESOLVED with `requested_version` + `constraint_version` qualifiers + `GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY`; parent-side `(c)` → UNRESOLVED with `parent_constraint_version`; **no fingerprint** (contract mints only for VERIFIED — verified `contract.py:128-131`); `constraint_entries` tally on both sides.
- **Depth-1 accounting** (`~220-230`): constraint lines tallied, NOT `direct_declarations`.
- **`(n)` behavior unchanged**: all R2.6.1 `test_n_marker_*` tests pass untouched; `requested_version`/`parent_requested_version` qualifiers intact.
- **Ordinary resolved dependencies unchanged**: `-> S`, `(*)`, plain entries stay VERIFIED (tests + probe).
- Malformed lines → disclosed `EXTRACTION_ERROR` (unchanged); repeated `(c)` entries dedupe by identity+confidence with `configurations` merged and tally counting occurrences.

**Finding F-R2 (Low, documentation-only):** the `_parse_node` **inline docstring** still carries the R2.6.1-era sentence "`(c)` marks a constraint-selected version that IS in use" — contradicting the implemented behavior and the (correct) module-level docstring. The implementation and module docstring are correct; the stale inline text is misleading for future readers. **Non-blocking**; recommend correcting it in the integration pass or the hygiene batch (one-line docstring edit).

## 4. Test quality [VERIFIED]

- **Coverage:** all 12 mandatory scenario classes are covered (§4 matrix of the implementation report maps 1:1 to the 15 tests — several scenarios carry multiple assertions: UNRESOLVED + status + qualifier + no-fingerprint + never-promoted).
- **Parent and child behavior both exercised** (S6/S7 + dedicated tests).
- **Combined marker precedence tested** (`test_constraint_combined_with_n_marker` — `(n)` wins, constraint disclosed).
- **Malformed-input preservation justified:** the malformed path was already correct pre-fix; its test passing pre-fix is honest preservation, disclosed as such.
- **Former incorrect `(c)` expectation replaced correctly:** the R2.6.1-era test was rewritten to the per-docs UNRESOLVED semantics with an explicit disclosure comment naming the correction.
- **Semantic, not implementation-coupled:** assertions target confidence/status/qualifiers/fingerprint/behavior, not internal structures; the fingerprint and downstream assertions are meaningful (no-fingerprint on constraint edges; fingerprint presence on resolved edges; the pipeline probe proves serialization behavior end-to-end).
- **Red-first reproduced independently:** the `6dc5566` module was materialized outside the repo and all 15 scenarios re-executed against it — **14/15 fail on the pre-fix module** (`r26_2_review/logs/review_prefix_per_test.txt`); S10 (malformed) correctly passes pre-fix. This confirms the reported **14 failed / 21 passed** (the 21 = 20 pre-existing + the 1 preservation test). **Post-fix: 35 passed / 0 failed** — confirmed by this review's run at the committed state (`1.07s`).

## 5. Oracle independence — critical acceptance gate [VERIFIED]

- **No production imports:** `tools/oracle_gradle.py` imports json/re/sys/pathlib only (inspected).
- **No shared classification helpers; independent semantics:** the oracle's `parse_node` derives `(c)` = no-resolved-version from the Gradle userguide text quoted in its module docstring — structurally independent (parent-pointer array vs stack; decoration consumption vs depth formula).
- **Expected output not derived from extractor output:** three-way expected sets are computed from the oracle's own tree walk.
- **Constraint entries explicitly compared:** `expected_constraints` vs `got_constraints` (edges carrying `GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY`) — WRONG/MISSING reported for the constraint class specifically; nothing is dumped into an ignored bucket (project-parent UNRESOLVED is counted separately and reported).
- **Constraint-only VERIFIED detection:** `constraint_confidence_mismatch` = constraint identity-pairs emitted VERIFIED (the F-R1 defect signature).
- **Fingerprint violations detected independently:** constraint-class edges carrying any fingerprint are counted.
- **Both directions reproduced by this review:**
  - **A — reject:** `python -I tools/oracle_gradle.py audit_output/r26_2/logs/phase1_constraint_probe.txt audit_output/r26_2/logs/phase1_constraint_probe_edges.json` → **exit 1**, `CONSTRAINT CONFIDENCE MISMATCHES … : 1` (`r26_2_review/logs/review_oracle_reject.txt`). The R2.6.1-era comprehensive fixture (pre-fix edges) is likewise rejected (exit 1).
  - **B — accept:** same fixture against the remediated extractor's edges → **exit 0**, 0 WRONG/MISSING on VERIFIED, `(n)` and `(c)` classes, 0 fingerprint violations (`r26_2_review/logs/review_oracle_accept.txt`).

## 6. Full-pipeline and downstream [VERIFIED from preserved probe + re-inspection]

The committed probe payload (`r26_2/results/scan_probe_c/`, scan exit 0): the constraint edge is UNRESOLVED with qualifiers retained in the payload (evidence not discarded); the resolved edge stays VERIFIED + fingerprint; **CycloneDX dependency entries: 0; SPDX relationships: 0** — zero constraint-derived leakage; join has no maven membership in the probe tree (by-design tier) and its VERIFIED-only index cannot promote the constraint edge (`cyclonedx_export.py:584`, `spdx_export.py:433+`, `dependency_intelligence.py` — re-inspected).

## 7. Regression verification [INDEPENDENTLY REPRODUCED — two full runs]

| Run | Command | Result |
|---|---|---|
| Delivery (inherited) | delivery-phase run at the same tree | 27 / 5,032 / 67 |
| **Review run 1** | `pytest tests/ -q --tb=no -rf` at `04e4bde` | **28 failed / 5,031 passed / 67 skipped (33:43)** — ONE extra failure |
| **Review run 2** | second identical full run | **27 failed / 5,032 passed / 67 skipped (18:03)** — baseline reproduced exactly |

- **Run-1 delta analyzed (identities, not aggregates):** the only extra failure was `tests/test_redos_budget.py::test_5mb_minified_js_no_regex_exceeds_budget` — **not in any baseline, unrelated to the Gradle change (ReDoS regex-budget test over a 5 MB minified JS fixture)**. It passes standalone (1.73s) and the whole module passes standalone (13/13, 6.92s). Same-commit run 2 reproduced **27/5,032/67 with failure identities 27/27 byte-identical** to the baseline (`f62c7e25`, diff empty — `r26_2_review/logs/review_run2_failure_ids_norm.txt`).
- **Classification: pre-existing environment-sensitive flake** (resource pressure during full-suite execution), exposed once in four full-suite runs at this code state (delivery 27 ✓, review run 1 28 ✗, review run 2 27 ✓). **Not a code regression; not introduced by R2.6.2.** See finding F-R3.
- npm byte-stability: **`67e638d8`** identical (double-run; canonical vs stored artifact) ✓. Gradle determinism + fingerprint rules re-verified ✓. W1: the R2.6.2-phase fresh re-scan at this code state showed **43/43 correct** (`r26_2/logs/phase6_w1_check.log`) — the W1 fixture is `(c)`-free [VERIFIED at this code state during the delivery phase; the committed code is identical].

## 8. Real-evidence assessment [VERIFIED]

`gradle` CLI absent; `~/.gradle/wrapper/dists` absent; wrapper + JDK 21 present (unchanged facts). **`REAL_GRADLE_EVIDENCE_NOT_ESTABLISHED` stands**; no download/install performed by this review.

## 9. Findings and severity

| ID | Finding | File:line | Severity | Blocks FF? |
|---|---|---|---|---|
| **F-R2** | Stale inline docstring in `_parse_node` still describes the R2.6.1-era `(c)` semantics ("IS in use") — contradicts the implemented behavior and the correct module docstring | `analysis/lock_graph/gradle.py` (`_parse_node` docstring, ~106) | **Low** | No (doc-only; correct in the one-line hygiene pass or at integration) |
| **F-R3** | `test_redos_budget.py::test_5mb_minified_js_no_regex_exceeds_budget` is environment-sensitive: failed once under full-suite resource pressure at the identical committed tree, passing standalone, module-standalone, in the delivery full run, and in review run 2 | `tests/test_redos_budget.py:236` | **Low** (pre-existing test robustness) | No — unrelated to R2.6.2; recommend a separate test-stabilization investigation (e.g. isolate the budget test or relax its resource sensitivity) |
| F-R4 | `REAL_GRADLE_EVIDENCE_NOT_ESTABLISHED` (evidence tier unchanged) | — | Medium (evidence, accepted) | No — disclosed |

No Critical/High findings. No defect introduced by R2.6.2 was found.

## 10. Integration recommendation

**SAFE TO FAST-FORWARD**: single authorized commit, direct parent on the target tip, exactly the 3 authorized files, semantic correctness independently verified, oracle two-direction proof reproduced, downstream zero-leak verified, regression baseline reproduced exactly in review run 2 with the single run-1 delta attributed to a pre-existing unrelated flake (identity-level evidence, not aggregate reasoning). **The verdict does not itself authorize integration** — FF requires the user's explicit approval. Recommended at integration time: correct the F-R2 docstring line as part of the integration commit series or the next hygiene batch (it cannot be bundled into `04e4bde`, which is frozen by this review).

## 11. Outstanding risks

1. F-R1-class residual: none — F-R1 is remediated; F-R3 is a new, unrelated test-robustness item.
2. `REAL_GRADLE_EVIDENCE_NOT_ESTABLISHED` + no tree matching (deferred) — unchanged disclosures.
3. The redos flake (F-R3) may recur sporadically in future full-suite runs; identity-diff discipline (not aggregate counts) must remain the acceptance mechanism.

## 12. Evidence index

| Evidence | Path / command | Result |
|---|---|---|
| Integrity | git inspections (§2) | all expected refs verified |
| Pre-fix per-scenario reproduction | materialized `6dc5566` module → `r26_2_review/logs/review_prefix_per_test.txt` | 14/15 red |
| Post-fix suite | `pytest tests/test_lock_graph_gradle.py -q` | 35 passed |
| Oracle A (reject) | exit 1 → `r26_2_review/logs/review_oracle_reject.txt` | F-R1 defect flagged |
| Oracle B (accept) | exit 0 → `r26_2_review/logs/review_oracle_accept.txt` | 0 mismatches all classes |
| Downstream re-inspection | `r26_2_review/logs/review_downstream_byte_stability.txt` | 0 CDX/SPDX gradle entries; evidence retained; 67e638d8; deterministic |
| Full regression run 1 / run 2 | `r26_2_review/logs/review_full_regression.log` / `review_full_regression_run2.log` | 28/5,031/67 then **27/5,032/67** |
| Identity diffs | `review_failure_ids_norm.txt` (run 1, +redos), `review_run2_failure_ids_norm.txt` (run 2, empty diff, `f62c7e25`) | flake isolated |
| Gradle docs | docs.gradle.org (fetched during the R2.6.1 review; semantics unchanged) | `(c)` = constraint, not dependency |

### Completion confirmation

Review file exists ✓ · findings carry evidence references ✓ · working tree has no unintended changes ✓ · all commits/branches/tags intact ✓.

**Stopping. `fix/r262-gradle-constraint-semantics` is NOT integrated and NOT pushed; R2.6.3/R3/production await explicit approval.**
