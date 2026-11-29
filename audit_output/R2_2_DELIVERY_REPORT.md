# R2_2_DELIVERY_REPORT.md
## R2.2 — Java Verified Dependency Graphs (Maven, Gradle) · Delivery Report · 2026-11-12

**Branch:** `feature/r2-multiecosystem-graph` @ `9adbefc` · **Base:** R2.1 final (`1bcd061`)
**Commits:** R2.2a `8977f77` · R2.2b `9cf3173` · R2.2c `97328f3` · R2.2d `2062c62` · R2.2e `f79c202` · R2.2f `9adbefc`
**No merge, no push.** Validated R1 branch/tag and all prior work untouched.

---

## 1. Executive summary

R2.2 delivers Java graph intelligence on the resolved-evidence tier: a Maven
extractor validated against **real, freshly generated offline `mvn
dependency:tree` evidence** (BenchmarkJava 131/131, WebGoat 166/166 — oracle
PASS ×2) and a Gradle extractor validated on hand-authored fixtures (Gradle
CLI absent — disclosed per GAP-R2-08). Manifests (`pom.xml`, `build.gradle`,
`settings.gradle`) structurally never produce edges. The R2.1 review
remediations (F-1/F-2/F-3) shipped in the same phase. The Maven scan then
exposed and fixed a genuine architecture-level defect: the exporter's
private purl builder disagreed with `scanner.purl` for Maven — resolved by
delegating to the single PURL authority end to end.

## 2. Changed-file inventory

| Commit | Files |
|---|---|
| `8977f77` | `versions.py` (F-1); `contract.py` + `poetry.py` + `uv.py` (F-2 consolidation); `tools/{oracle_poetry,oracle_uv,oracle_nodegoat,crossformat_check}.py` (F-3 promotion, git mv); `tests/test_lock_graph_poetry.py` + `test_lock_graph_contract.py` (F-1/F-2 tests) |
| `9cf3173` | `analysis/lock_graph/maven.py` (new); `registry.py` (Maven wiring + manifest disclosures); `tests/test_lock_graph_maven.py` (new); `tools/oracle_maven.py` (new) |
| `97328f3` | `analysis/lock_graph/gradle.py` (new); `registry.py` (Gradle wiring); `tests/test_lock_graph_gradle.py` (new); `tools/oracle_gradle.py` (new); `contract.py` (additive tally pass-through) |
| `2062c62` | `maven.py` (optional-marker from real evidence); `tools/oracle_maven.py`; `tests/test_lock_graph_maven.py` |
| R2.2e | `reporting/cyclonedx_export.py` (single PURL authority); `tests/test_cyclonedx_ref_resolution.py` (+maven resolution test, scoped-vocabulary update) |
| R2.2f | `analysis/lock_graph/{gradle,maven}.py` (FND-03 span compliance: WINDOW_6/60/80 slice bounds from `analysis.spans`) |

## 3. Test results

| Suite | Passed | Failed | Duration | Status |
|---|---:|---:|---:|---|
| Maven extractor (new) | 14 | 0 | <1s | ✅ (red-first) |
| Gradle extractor (new) | 12 | 0 | <1s | ✅ (red-first) |
| F-1/F-2 remediation tests (new) | 2 | 0 | <1s | ✅ (red-first) |
| Exporter single-authority tests (new/updated) | 12 | 0 | <1s | ✅ |
| Targeted set (all Task 2–4/R1/R2.1 suites) | 214 | 0 | 4s | ✅ |
| Count-parity render | 5 | 0 | ~8 min | ✅ |
| **Full regression (final R2.2 state)** | **see §7** | — | — | identity diff vs 27-failure baseline |

## 4. Independent oracle results

| Corpus | Evidence | Oracle verdict |
|---|---|---|
| BenchmarkJava `dependency:tree` (committed 2026-09-11 real evidence) | Maven | **PASS — 131/131, 0 wrong, 0 missing** |
| BenchmarkJava tree (freshly regenerated offline, 2026-11-12) | Maven | 132 lines, byte-equivalent content — reproducible |
| WebGoat tree (freshly generated offline, 2026-11-12) | Maven | **PASS — 166/166, 0 wrong, 0 missing** (after the `(optional)` marker fix below) |
| Gradle fixture (hand-authored; CLI absent — GAP-R2-08) | Gradle | **PASS — 3/3 VERIFIED identities, 4 direct declarations counted, 0 wrong/missing** |

Real-evidence payoff: the freshly generated WebGoat tree exposed a real
Maven output shape the extractor mis-parsed — optional dependencies carry a
trailing `(optional)` marker after the scope. Fixed red-first (`2062c62`);
the marker maps to `scope=optional` while `scope_declared` keeps the maven
scope.

## 5. Maven end-to-end benchmark (sandbox scan)

Sandbox (`data/outputs/r22_maven_scan_input/benchmarkjava/`): hand-authored
minimal `pom.xml` (membership rows for 6 direct deps) + the REAL
BenchmarkJava `dependency-tree.txt` — the repository corpus itself untouched
(evidence written to `audit_output/evidence/maven/`). Scan EXIT=0.

| Metric | Value | Verdict |
|---|---|---|
| Payload verified edges | 131 (all MAVEN_DEPENDENCY_TREE, VERIFIED) | ✅ |
| Join matched (ecosystem-scoped) | 5, by_ecosystem maven tallies populated | ✅ direct rows keep manifest introduction (Task 3 rule) |
| Join parented | 0 — all 6 sandbox rows are direct pom declarations | ✅ correct |
| CycloneDX | 6 components, 0 dangling, honest drop-and-count tallies | ✅ |
| Cross-format checker | PASS | ✅ |

CDX edge pairs are zero in this sandbox by construction: tree parents are
either the project (not an SBOM component → dropped-and-counted) or
transitive children absent from the 6-row SBOM; version-exact identity
additionally refuses a 2.3.3-vs-2.3.1 mismatch by design. Maven CDX pair
resolution is unit-proven (`test_maven_contract_edges_resolve_single_purl_authority`).

## 6. Architecture-level finding fixed: single PURL authority in the exporter

The Maven scan exposed that the exporter kept a **private raw purl builder**
(`pkg:maven/g:a@v`) disagreeing with `scanner.purl` (`pkg:maven/g/a@v`) —
the same two-vocabulary defect class W1 closed for scoped npm, resurfacing
cross-ecosystem via contract edges. Fixed by delegating `_purl` to
`scanner.purl` (R2.2e).

Disclosed behavior change (ground rule 7): npm **unscoped** refs
byte-identical (probed against the NodeGoat baseline artifact);
npm **scoped** refs change raw `@` → `%40` across 16 NodeGoat components —
the purl-spec-correct spelling, now consistent with contract edges and the
join. `dependencies[]` structure verified identical after scoped
normalization.

## 7. Full regression (final R2.2 state, commit `9adbefc`)

**4,868 passed / 27 failed / 67 skipped (24:51)** — failure-identity diff vs
the standing baseline: **empty, 27/27 identical, zero new regressions**
(`logs/r22_full_regression.txt`, `logs/r22_failure_ids.txt`). +29 passed vs
the R2.1 baseline (4,839) = exactly the new R2.2 tests. Process notes: two
earlier runs were superseded — the first caught the FND-03 span rule on the
new Java extractors (fixed R2.2f `9adbefc`, oracles re-validated), the
second ran before that fix; the final run above is at the final commit.

## 8. Scenario coverage (§8, Java-applicable)

Direct (1 — root/level-1 counted; Maven root edges from the project line) ✓ ·
one/multi-level (2,3) ✓ · multiple parents (4) ✓ · duplicate versions across
branches (5) ✓ · multiple versions of same parent (6 — Maven tree nodes per
instance) ✓ · classifier coordinates (7 — qualifier) ✓ · missing versions →
UNRESOLVED (8) ✓ · optional (9 — `(optional)` marker + Poetry/uv extras) ✓ ·
dev/test scopes (10 — test scope verbatim; Pipfile develop) ✓ · platform/
TFM qualifiers (11 — classifier/packaging; TFM rides with R2.5 NuGet) ✓ ·
replacements/aliases (12 — Maven conflict `->` with requested/selected
disclosure; Go replace deferred to R2.4) ✓ · malformed (13) ✓ · missing
evidence (14 — manifests UNSUPPORTED, membership disclosed) ✓ · ambiguous
(15 — carried from R2.1 semantics; Maven tree resolution is per-node exact)
✓ · cycles (16 — legal declared data, no walk) ✓ · duplicates (17 —
fingerprint dedupe + tally) ✓ · incomplete metadata (18 — downgraded, never
invented) ✓.

## 9. Outstanding limitations

1. **Gradle real resolved evidence unavailable** (CLI absent; GAP-R2-08) —
   fixtures hand-authored; when Gradle output becomes available, the oracle
   validates it with zero code changes.
2. **Maven multi-module aggregator output** parses per-root (each module's
   tree section yields its own root edges) — validated on single-root real
   evidence; multi-root real evidence pending (GAP-R2-08).
3. **project-parented edges** (`project :core` subtrees) disclose as
   UNRESOLVED (`PROJECT_PARENT_UNSUPPORTED`) — no registry identity exists
   for workspace modules; registered follow-up.
4. npm scoped bom-refs changed raw → `%40` (single authority) — disclosed
   in §6; downstream consumers keyed to the raw spelling must normalize.
5. `gradle.lockfile` membership-only (flat pins, no parent map) — disclosed.

## 10. Acceptance criteria (master prompt §9) — verdict

Zero invented verified edges ✅ (oracles 0 invented ×3) · correct identity
✅ (GA coordinates; classifier/packaging qualifiers) · correct parent-child
✅ (oracle 131/131, 166/166, 3/3) · ambiguity/parent-instance handling ✅
(carried semantics; join by_ecosystem) · deterministic fingerprints ✅ ·
explicit unsupported/unresolved reporting ✅ (manifests, gradle.lockfile,
project refs, omitted refs, `(n)`) · no R1/npm regression ✅ (engine
untouched; npm structure stability proven; parity green; identity diff
clean) · cross-format consistency ✅ (checker PASS on the Maven scan).

**R2.2 COMPLETE. Stopping here — awaiting separate approval for R2.3
(JavaScript: Yarn, pnpm).**
