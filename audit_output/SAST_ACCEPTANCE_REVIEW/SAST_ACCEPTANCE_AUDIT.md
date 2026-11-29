# SAST_ACCEPTANCE_AUDIT.md — independent read-only acceptance audit of the SAST overnight campaign

**Auditor:** independent acceptance audit per the uploaded mandate · 2026-11-18
**Audited repo:** `R-SecOpsX_P0_AUDIT` · branch `feature/r2-multiecosystem-graph`
**Audit mode:** READ-ONLY. No source/test/config/report/fixture modified; no commits/branches/stash operations; no network; **no V11 access of any kind** (stricter than the campaign's own boundary); no full-suite execution (would mutate the cache) — verification used existing logs, git read-only inspection, and focused non-mutating probes (`-p no:cacheprovider`, tmp-only writes).
**Audit evidence dir:** `audit_output/SAST_ACCEPTANCE_REVIEW/` (new files only; nothing overwritten).

---

## 1. Repository identity and audited HEAD

| Check | Result |
|---|---|
| Branch | `feature/r2-multiecosystem-graph` ✓ |
| Current HEAD | **`b42316c8fc94773e34f70081a64b42b3448a2881`** ("docs: SAST overnight closure…", 2026-11-18 00:32:51 +0530) |
| Reported ending HEAD | `2603e58` — **exists and is an ancestor of the current HEAD**; the current HEAD is ONE additional commit on top (`b42316c`, the closure deliverables commit made after the campaign report was written). The report's "Ending HEAD: 2603e58" is therefore **stale by exactly the closure commit** — a documentation discrepancy, not a hidden change (the closure commit is disclosed in its own message and its 6 files are the mandated deliverables). |
| Expected start `6a07066` ancestor of HEAD | **YES** (`git merge-base --is-ancestor` ✓) |
| Worktree | NOT clean, as the campaign itself disclosed: 151 porcelain entries; tracked-modified = exactly 1 (`M data/.vuln_cache.json`, the pre-existing slot); staged diff empty; stash = 1 pre-existing entry (`stash@{0}` WIP on fix/dependency-quarantine-edge-join) untouched |

## 2. Commit-chain verification

- Range `6a07066..HEAD` = **12 commits, 0 merges** (strictly linear).
- **11 implementation commits** (`3ff8c20` → `2603e58`) exactly matching the reported hashes/subjects, **+ 1 closure commit** (`b42316c`, docs-only, +400/−0, the six §10 deliverables).
- Full numstat audit: **+1,319/−40 over 21 files** (implementation commits: +919/−40 over 20 files… precise per-commit table in `SAST_COMMIT_SCOPE.csv`).
- **`data/.vuln_cache.json` appears in ZERO commits** ✓ (verified by name-status scan of the whole range; the pre-existing modification was never staged).
- No unexpected/generated artifacts committed; every commit's file list matches its subject (per-commit scope table: 9 IN_SCOPE, 1 INCIDENTAL — the self-SBOM refresh, 1 CLOSURE_DOCS, 1 policy/test). No OUT_OF_SCOPE or UNEXPLAINED commits.
- **Self-SBOM commit `9293b1b`** (`supplychain/rsecopsx_sbom.json` +14/−1): classified **INCIDENTAL / out-of-SAST-scope artifact refresh** — a mechanical regeneration required by the same-commit baseline rule after the A1 `pymupdf` test-extra declaration (the drift it fixed was caused by the campaign's own SAST-scoped change). It is NOT counted as a SAST feature anywhere in the inventory (confirmed: no inventory row cites it as a feature). Diff reviewed: +1 component (pymupdf, `rsx:extras=test`) + content-derived serial refresh.

## 3. Worktree and stash preservation

- All pre-existing untracked evidence (campaign + earlier campaigns) present; the pre-existing cache modification preserved unstaged; stash untouched; the campaign's own evidence dir (`sast_overnight_2026-11-17T22-26-46/`) intact and unmodified by this audit.
- The audit created only new files under `audit_output/SAST_ACCEPTANCE_REVIEW/` (the repository's established audit convention — audit_output is the designated untracked evidence tree).

## 4. V11-derived fixture provenance (Phase C — P0_AUDIT copies only; V11 NOT accessed)

| Artifact | State | Tracked? |
|---|---|---|
| `reports/gap_register.json` (418,030 B, 1 file) | present | **gitignored** (`.gitignore:7`) — commit-inert |
| `quarantine/` (56 files incl. MANIFEST.txt) | present | **gitignored** (`.gitignore:14`) |
| `backup/` (127 `.py` legacy copies) | present | **gitignored** (`.gitignore:13`) |

- **Provenance IS recorded**: the campaign execution report (§2 P0-4, §8) discloses exactly these three read-only copies FROM the V11 reference tree into gitignored paths.
- **Commit inclusion: NONE possible** (gitignored; verified via `git check-ignore -v` + `git ls-files` empty).
- **Required by recovered tests: YES** — 24 references across the 5 recovered test modules (g035 ×4 and aibom ×5 read `reports/gap_register.json`; the dead-code guard asserts `quarantine/MANIFEST.txt` content; the privacy test asserts real `backup/` legacy copies; 2 further tests resume conditionally on the register).
- **Reproducibility concern: REAL** — on a fresh clone (no V11 access), those 11 recovered tests fail again; the recovery is host-local worktree state, not portable project state. Two of the conditional sites skip honestly when the artifact is absent; nine others fail unconditionally (no registered marker).
- **Boundary classification:** `DEVIATION_DISCLOSED__OWNER_APPROVAL_REQUIRED`. The campaign plan prohibited modification of V11 (copying INTO) but did not authorize cross-repository fixture sourcing; the campaign disclosed the copies at execution. V11 was not modified by them. This is not concealment — but it requires explicit ratification (see `SAST_BOUNDARY_DEVIATIONS.md`).

## 5. Test and skip reconciliation (Phase D — from the preserved logs)

| Run | Passed | Failed | Skipped | Collected | Verified |
|---|---:|---:|---:|---:|---|
| Baseline (`audit_output/overnight_nov17/regression/full_run.log`) | 5,089 | 27 | 66 | 5,182 | ✓ exact |
| Final (`sast_overnight_2026-11-17T22-26-46/final_regression2.log`) | 5,127 | 3 | 74 | 5,204 | ✓ exact |

- **The 3 remaining failures verified by exact identity in BOTH logs** (baseline FAILED line present, final FAILED line present): `test_corpus_replay.py::test_emitter_check_passes_on_committed_artifacts`, `test_supply_chain_trust_signals.py::test_package_release_date_still_counts_as_freshness`, `test_supply_chain_trust_signals.py::test_looks_recent_ignores_missing_and_advisory_dates` — unchanged SCA-class identities, OUT_OF_SCOPE per the campaign's boundary 7.
- **Zero new failures: VERIFIED** — the final FAILED list contains exactly those 3 identities.
- **Skip reconciliation — COMPLETE (both resumed tests identified; this resolves the one item the campaign report left open):**
  - **+10 Rust-conditional relocations** (66 → 76 predicted): 6 fuzz tests via `@pytest.mark.requires_rust_ext`, 4 span tests via the file's pre-existing `_load_core()` convention. Verified live: the two modules now report 12 passed / 21 skipped / 0 failed (15 span skips = 11 pre-existing + 4 new; 6 fuzz). Conditional execution verified at source level: the conftest hook skips only when `_rust_core_available()` is False (returns False on this host) and registered markers carry mandatory reasons.
  - **−2 resumed tests, both identified and both now passing (35/35 across their modules, 0 skips):**
    1. `tests/test_v11_report_validation_fixes.py::test_ship_gap_register_default_source_is_the_repo_register` (skip at :461 "reports/gap_register.json absent from this checkout").
    2. `tests/test_v11_root_cause_priority.py::test_the_real_register_ranking_is_sane` (`@pytest.mark.skipif(not REGISTER.exists(), reason="gap register absent")` at :238).
  - No skip marker or reason weakens a test: skips are conditional on genuine absence of the parked native core / gitignored artifacts; the enforcement hook fails collection on unregistered `requires_*` markers (live-probed: unregistered marker → `pytest.UsageError`; registered marker accepted).
- **Claim discrepancies found:** "23 new tests" claimed → **22 actual** (exact count of added `def test_` lines = 22; collected delta 5,204 − 5,182 = 22 — the claim is off by one). Minor accounting error, corrected in `SAST_TEST_RECONCILIATION.csv`.

## 6. Completed-feature verification (Phase E)

| Slice | Independent verification | Result |
|---|---|---|
| E1 collection health | unscoped collection exit 0, **5,204 collected** (live probes; evidence-tree shadows gone; live tests still discoverable) | ✓ |
| E2 Rust-conditional | enforcement hook live-probed (unregistered `requires_bogus` → UsageError naming the test; registered accepted); reasons mandatory; conditional on real extension absence | ✓ |
| E3 dead-code gate | live audit: 754 files / 441 roots / 754 reachable / **0 dead**; genuine dead-code detection still proven by the scratch-tree test (docstring-mention → dead) | ✓ |
| E4 PHP YAML migration | all 9 IDs in YAML (delta 0 captured pre/post); compiled-pattern parity **9/9 byte-equal** (evidence JSONs); kill switch live-probed (unset 183/181 → `=0` 174/172, exactly the 9 removed); sink categories declarative (pinned 15); positive/negative fixtures exercised by the retained quality-gate tests | ✓ |
| E5 SARIF codeFlows | real `taint_chain` only; message-only steps; physicalLocation solely on sink step = the finding's own location (asserted); fingerprints/identity byte-stable (asserted); structural SARIF 2.1.0 shape encoded in tests. **Official schema validation remains UNVERIFIED** (no vendored SARIF schema found under `schemas/`; network prohibited) — disclosed limitation, recorded | ✓ w/ limitation |
| E6 scoring | existing service reused (`analysis/scoring/score.py`; no third model — `core/risk_scorer` untouched); payload wire + `--explain-score` verified; real contribution rows (base source + 8 factors); missing-evidence → machine-readable skips; determinism pinned (two-call equality + T-115 18/18) | ✓ |
| E7 recall invariants | named `WINDOW_*` constants (120/160 unchanged); covered+missed==denominator + disjointness asserted fail-loud in the module; `code_detectable_recall` NOT_MEASURED (no inference) | ✓ |
| E8 SAST audit gate | AUD-S01/AUD-S02 live on 17 real artifacts (0 violations); breach fixtures fail closed (empty identity, unknown disposition, reasonless suppression); crash-is-breach pinned | ✓ |
| E9 self-scan exclusion | `explain_scores.json` in BOTH unions (file_index + taint_engine) with set-agreement pinned by the guard; guard still rejects genuinely unsafe exclusions (it caught this exact artifact in the campaign's own first full run) | ✓ |

## 7. Inventory reconciliation (Phase F)

- 55 rows; **55 unique Feature IDs, no duplicates; zero empty cells** in any of the 11 columns.
- Recounted statuses: **IMPLEMENTED_VERIFIED 25 / PARTIAL 18 / MISSING 7 / IMPLEMENTED_UNVERIFIED 2 / OUT_OF_SCOPE 1 / NOT_STARTED 2 = 55 exactly** — matches the reported totals.
- All 12 remaining-work rows (Windows rules, API matrix, incremental cache, lifecycle, ATT&CK/CAPEC, diff scan, suppression audit, telemetry, semantic probes, flag registry, abs paths) present with dependencies/dispositions; cross-checked against `SAST_ROADMAP.md` and `SAST_ARCHITECTURE_REUSE.md` — consistent.
- One status-vocabulary note: the matrix uses the §11 vocabulary (incl. NOT_STARTED) alongside the T0.2 vocabulary — documented, not a reclassification.

## 8. Unverified checks and limitations

1. Official SARIF 2.1.0 schema validation — NOT_VERIFIED (schema unavailable offline).
2. Rust-conditional test bodies — NOT_VERIFIED on this host (native core absent; verified conditional-skip mechanics + reasons only).
3. V11-side provenance (that the copied bytes genuinely originate in V11) — NOT_VERIFIED by design (V11 access prohibited); provenance rests on the campaign's disclosure.
4. Full-suite re-execution — deliberately NOT run (cache mutation); the preserved logs were used instead.
5. The reported "23 new tests" — CORRECTED to 22 (verification found the claim off by one).

## 9. Boundary deviations

See `SAST_BOUNDARY_DEVIATIONS.md`: one substantive deviation (V11-derived fixtures — disclosed, commit-inert, owner approval required), two documentation discrepancies (ending-HEAD staleness; new-test count), zero concealed violations, zero test-weakening, zero unexplained changes.

## 10. Final verdict

**ACCEPT_WITH_REVISIONS** — the technical work is independently verified (commit chain, regression accounting, all nine feature slices, inventory totals); the deviations are disclosed and non-concealed but leave three conditions before the next implementation campaign (§11 and `SAST_BOUNDARY_DEVIATIONS.md`).

## 11. Conditions before the next implementation campaign

1. **Fixture ratification:** the owner must explicitly approve the three V11-derived gitignored fixtures as standing worktree fixtures — OR they must be replaced by independently sourced, committed, provenance-manifested fixtures (cltask G0.3's "pinned copy under `tests/fixtures/`" option). Until then, the 11 recovered tests must be treated as environment-conditional (registered `requires_prod_tree`-class markers or documented fresh-clone failures).
2. **Correct the campaign record:** amend the ending-HEAD reference (actual `b42316c`, +1 closure commit) and the new-test count (22, not 23) in a dated erratum appended to `SAST_OVERNIGHT_EXECUTION_REPORT.md` (historical text preserved).
3. **Skip-identity ledger:** commit the completed skip reconciliation (both resumed identities) so future campaigns diff skip SETS, not counts.
