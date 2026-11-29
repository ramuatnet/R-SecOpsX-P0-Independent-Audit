# R2_1_DELIVERY_REPORT.md
## R2.1 — Python Verified Dependency Graphs · Delivery Report · 2026-11-12

**Branch:** `feature/r2-multiecosystem-graph` (off `c350b07`, tag `r1-validated-20261112` untouched)
**Commits:** R2.1a `b179eb5` · R2.1b `1170ad8` · R2.1c `1394837` · R2.1d `09db252` · R2.1e `1bcd061`
**No merge, no push.** Validated R1 integration branch untouched.

---

## 1. Executive summary

R2.1 delivers the common lock-graph contract and the first two verified-edge
extractors (Poetry, uv), honest membership-only disclosure for Pipenv, the
npm adapter (engine untouched), and the ecosystem-scoped multi-ecosystem
join. Both extractors are oracle-validated on real corpora (90/90 DVAP,
8/8 flask) and the whole chain is proven end-to-end through real scans —
including a genuine integration defect the scans caught (CycloneDX contract-
edge serialization) that was fixed red-first and re-verified byte-stable
against the npm baseline.

## 2. Changed-file inventory (R2.1a–e)

| Commit | Files |
|---|---|
| `b179eb5` | `analysis/lock_graph/{__init__,contract,registry,npm_adapter,pipfile}.py` (new package); `scanner/dependency_intelligence.py` (join extension); `main.py` (registry dispatch); tests: `test_lock_graph_contract.py`, `test_join_multiecosystem.py` (new), `test_dependency_quarantine_join.py` (contract-semantics update, disclosed) |
| `1170ad8` | `analysis/lock_graph/{poetry,versions}.py`; `registry.py` wiring; `tests/test_lock_graph_poetry.py` (new); `audit_output/staging/oracle_poetry.py` (oracle instrument) |
| `1394837` | `analysis/lock_graph/uv.py`; `registry.py` wiring; `tests/test_lock_graph_uv.py` (new); `audit_output/staging/oracle_uv.py` |
| `09db252` | `reporting/cyclonedx_export.py` (contract-edge bridge); `tests/test_cyclonedx_ref_resolution.py` (+2 tests); `crossformat_check.py` (root-presence heuristic corrected) |
| `1bcd061` | `analysis/lock_graph/versions.py` (FND-03 span-table compliance: WINDOW_M1/M2/1 slice bounds from `analysis.spans`) |

Architecture changes: the join is ecosystem-scoped (approved R2.0 contract);
`evidence_policy` → `VERIFIED_LOCKFILE_EDGES_ONLY`; additive `by_ecosystem`
tallies; npm engine byte-untouched (adapter wraps it).

## 3. Test results

| Suite | Passed | Failed | Duration | Status |
|---|---:|---:|---:|---|
| Contract/registry/adapter + join multi-ecosystem (new) | 23 | 0 | <1s | ✅ (red-first) |
| Poetry extractor (new) | 14 | 0 | <1s | ✅ (red-first) |
| uv extractor (new) | 11 | 0 | <1s | ✅ (red-first) |
| Exporter bridge (new) | 2 | 0 | <1s | ✅ (red-first) |
| Targeted set incl. all Task 2–4/R1 suites | 166 | 0 | 3.5s | ✅ |
| Count-parity render | 5 | 0 | 8:23 | ✅ |
| Full regression (final R2.1 state) | 4,839 | 27 | 67 | 20:25 | ✅ identities 27/27 identical to baseline |

One pre-existing test updated with the approved contract change:
`test_join_ignores_non_npm_records` → `test_npm_edge_never_joins_a_pypi_record`
(ecosystem-scoped identity preserves the security property structurally;
tally moves `skipped_non_npm` → `unmatched`).

## 4. Independent oracle results (never extractor-vs-itself)

| Corpus | Extractor | Oracle verdict |
|---|---|---|
| DVAP `Damn-Vulnerable-RESTaurant-API-Game` poetry.lock | Poetry | **PASS — 90/90 expected declarations, 0 wrong, 0 missing, 0 invented, 0 ambiguity mismatches** (validated both extractor-direct and end-to-end through the scan payload) |
| flask uv.lock | uv | **PASS — 8/8, 0 wrong, 0 missing, 0 invented** (scan payload) |

Oracle cross-validation caught and resolved three real issues before
delivery: `||` union constraints (pylint), LIST-alternative declarations
(dill), and two oracle-side bugs (lenient numeric prefixes; exclusive-bound
increments) — the oracle is now strict, and the extractor was validated
against it, not the reverse.

## 5. Benchmark comparison (real scans, EXIT=0)

| Metric | DVAP (poetry) | flask (uv) | NodeGoat (npm, regression guard) |
|---|---|---|---|
| Canonical SBOM rows | 75 | 99 | 1,091 (= Task 6 baseline) |
| Verified edges extracted | 90 | 8 | 1,928 (= engine baseline) |
| Join matched / parented | 55 / 38 | 8 / 0† | 1,063 / 681 (= baseline) |
| Join ambiguous (multi-parent / versions) | 13 / 0 | 0 / 0 | 277 / 77 (= baseline) |
| Unmatched | 20 | 91 | 28 (= baseline) |
| Heuristic candidates leaked | 0 | 0 | 0 |
| CycloneDX dependency entries | 31 | 0‡ | byte-identical to baseline artifact |
| Dangling refs | 0 | 0 | 0 |
| Parent provenance rows | 51 | 0 | 1,049 (= baseline) |
| Cross-format checker | PASS | PASS | PASS |

† All 8 flask edges' children are direct project deps — direct rows keep
their manifest introduction (Task 3 rule); parented=0 is correct.
‡ All 8 flask edges parent on the scanned project itself, which membership
parsers do not emit as a component → dropped-and-counted (tally disclosed,
0 dangling); the verified edges remain fully visible in the JSON payload.
Same disclosure applies to 3 DVAP edges (project package). Registered as a
follow-up consideration (mapping a real project package to CycloneDX
`metadata.component`), not silently fixed.

## 6. Scenario coverage (master prompt §8)

Direct (1) ✓ · one-level (2) ✓ · multi-level chains (3) ✓ · multiple parents
(4) ✓ · duplicate child versions with constraint selection (5) ✓ · multiple
versions of the same parent (6) ✓ · namespaced identity via PEP 503
normalization + Maven/Go join tests (7) ✓ · missing versions → UNRESOLVED
(8) ✓ · optional/extras → scope+qualifiers (9) ✓ · dev groups (10 — poetry
dev-deps appear as package.dependencies; Pipfile develop counted; full
group-classification rides on the existing parser) ✓ · platform markers →
qualifiers (11) ✓ · replacements/aliases — uv editable/path sources
qualifier-level (12, deeper per-ecosystem forms deferred to R2.3/R2.4 where
they are native) · malformed lockfiles → EXTRACTION_ERROR disclosed (13) ✓ ·
missing relationship evidence → NO_VERIFIED_EDGES (14) ✓ · ambiguous
resolution → AMBIGUOUS + candidates (15) ✓ · cyclic input → cycles are legal
declared data, no walk (16) ✓ · duplicate records → fingerprint dedupe +
tally (17) ✓ · incomplete metadata → INVALID/downgraded, never invented
(18) ✓.

## 7. Full regression (final R2.1 state, commit `1bcd061`)

**4,839 passed / 27 failed / 67 skipped (20:25)** — failure-identity diff vs the
standing baseline: **empty, 27/27 identical, zero new regressions**
(`logs/r21_full_regression.txt`, `logs/r21_failure_ids.txt`). Passed delta
vs the R1 baseline (4,794): +45 = exactly the new R2.1 tests.

Process notes (disclosed): the first regression run was stopped mid-run when
the benchmark scans exposed the CycloneDX contract-edge defect (a mixed
state would have been meaningless); re-run at `09db252` caught one new
failure — the FND-03 span-table style rule on `versions.py` slice bounds —
fixed red-first in `1bcd061` (WINDOW_M1/M2/1 from `analysis.spans`; a
corrupted intermediate docstring was recovered by clean rewrite, oracles
re-validated PASS), and the final run above is at that commit.

Final commit sequence: R2.1a `b179eb5` · R2.1b `1170ad8` · R2.1c `1394837` ·
R2.1d `09db252` · R2.1e `1bcd061`.

## 8. Outstanding limitations (disclosed)

1. **Pipenv verified edges impossible from the format** (GAP-R2-01) —
   membership-only disclosure shipped; `graph_status: UNSUPPORTED_FORMAT`,
   membership counted, edges always empty.
2. **Project-package edges** (8 flask, 3 DVAP) drop-and-count in CycloneDX
   because the scanned project is not an SBOM component — JSON payload
   complete; mapping real project packages to `metadata.component` is a
   registered follow-up (R2.6/R3 consideration).
3. **`packaging` unavailable** — the constraint matcher is self-contained;
   pre-release suffixes compare as numeric release prefixes (disclosed in
   `versions.py`); full PEP 440 ordering deferred until a corpus demands it.
4. **uv.lock `[[package]]` wheels/sdist metadata** not edge-relevant;
   workspace/editable members resolve through their registry identities
   where present, else drop-and-count.
5. Maven/Gradle/Go/Cargo/Yarn/pnpm/NuGet extraction: **not in R2.1 scope**
   (R2.2–R2.5; registry stubs disclose until their phases).

## 9. Acceptance criteria (master prompt §9) — verdict

No fabricated verified edges ✅ (oracle: 0 invented) · no incorrect
parent-instance selection ✅ (0 wrong; ambiguity disclosed) · deterministic
output ✅ (byte-identical re-runs; stable fingerprints) · correct version
associations ✅ (constraint-selection tests) · correct canonical PURLs ✅
(single authority, unit-pinned) · explicit ambiguity ✅ (AMBIGUOUS + candidates)
· correct dependency summaries ✅ (single gate, parity green) · no npm
regression ✅ (engine untouched; byte-stability proven) · consistent
CycloneDX and JSON ✅ (bridge fixed red-first; cross-format PASS ×3).

**R2.1 COMPLETE. Stopping here per the implementation controls — awaiting
separate approval for R2.2 (Java).**
