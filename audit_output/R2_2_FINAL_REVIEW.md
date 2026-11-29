# R2_2_FINAL_REVIEW.md
## R2.2 Final Review — Java Verified Dependency Graphs (Maven, Gradle) · 2026-11-13

**Scope:** read-only pre-R2.3 acceptance review of R2.2 as delivered on
`feature/r2-multiecosystem-graph` @ `9adbefc` (R2_2_DELIVERY_REPORT.md,
accepted provisionally). No source, test, or fixture was modified; no
commits, branches, merges, or pushes. All verification was executed
independently in the P0_AUDIT worktree; instruments and raw outputs are in
`audit_output/r22_review/` (untracked evidence area).

---

## 1. Executive verdict

**ACCEPTED-QUALITY · R2.3 READY (WITH CONDITIONS).** Every headline claim in
the delivery report reproduced independently: six commits verified
(ancestry, inventory, R1 preservation), all five oracles re-run PASS on
real/fixture evidence, the Maven evidence regeneration reproduced
byte-equivalent, the Maven sandbox scan reproduced byte-identical to the
delivery's artifact, the R2.2e exporter change isolated to exactly the
disclosed scoped-purl spelling change, targeted suites + parity suites
green, and the full regression re-run matched 4,868/27/67 with failure
identities 27/27 identical to the standing baseline. Eight findings were
raised — **one Medium (latent, Gradle `(n)` honesty defect) and seven
Low/cosmetic** — none blocking R2.3 (JavaScript: Yarn/pnpm); two are
**gates for any future real-Gradle-evidence validation** (§4, R-1/R-2).

---

## 2. The eight requested verification areas

### 2.1 Commits, ancestry, inventory, R1 preservation — VERIFIED

- Six commits, linear chain rooted at R2.1e `1bcd061` → `8977f77` (R2.2a,
  parent `1bcd061e830277320416b1656c9949cafcee994a`) → `9cf3173` →
  `97328f3` → `2062c62` → `f79c202` → `9adbefc` (HEAD). `git log
  c350b07..9adbefc` = exactly the 5 R2.1 + 6 R2.2 commits; merge-base of
  HEAD and `c350b07` is `c350b07` (R1 tip).
- R1 preservation confirmed: branch `fix/r1-identity-purl` @ `c350b07`,
  branch `integration/dependency-evidence-r1` @ `c350b07`, annotated tag
  `r1-validated-20261112` → `c350b0711c277bf4a08f81c3081234d13f48cbae`.
  All Task 2–4 branches present at their recorded hashes.
- Changed-file inventory across `1bcd061..9adbefc` = 19 files
  (+1,545/−37), matching the delivery §2 table exactly:
  `analysis/lock_graph/{contract,gradle,maven,poetry,registry,uv,versions}.py`,
  `reporting/cyclonedx_export.py`, 5 test files, 6 tools/ instruments.
  **The npm engine (`analysis/npm_lock_graph_v2.py`), scanner/, join, and
  main.py are untouched.** Worktree dirty state preserved (only the
  pre-existing modified `data/.vuln_cache.json` remains modified; test/scan
  runs appended cache entries — disclosed, untracked-area behavior shared
  with all prior validation runs).

### 2.2 Maven parser correctness vs both real artifacts — VERIFIED (independently)

- Evidence authenticity: `audit_output/evidence/maven/benchmarkjava-tree.txt`
  is **byte-identical (SHA-256 `2ef1f4c6…78bb2f`) to the committed real
  corpus artifact**
  `prodtest/BenchmarkJava-master/dependency-tree-rsecopsx-validation-20260911.txt`.
- Extractor re-run (fresh process, registry dispatch): BenchmarkJava
  **131 VERIFIED edges**, WebGoat fresh tree **166 VERIFIED edges**
  (166 lines +1 root = 167 ✓), tallies clean.
- Independent oracles re-run (`tools/oracle_maven.py`, structurally
  different parent-derivation): **131/131 PASS (0 wrong/0 missing)** and
  **166/166 PASS (0 wrong/0 missing)**.
- Real-evidence regeneration reproduced: `mvn 3.9.16 -o dependency:tree`
  on the BenchmarkJava corpus → 132 lines, **byte-equivalent to the
  committed 2026-09-11 evidence** (diff empty modulo EOL) — the
  delivery's offline-reproducibility claim is confirmed, not just cited.
- Real `(optional)` marker verified on the WebGoat tree (lombok edge:
  `scope=optional`, `scope_declared=provided`, VERIFIED, version intact).
- Findings F-3 (classifier qualifier), F-4 (depth label), F-5 (console
  capture) below — none affects edge parentage/identity on the validated
  evidence shapes.

### 2.3 Gradle parser correctness + real-output plan — VERIFIED ON FIXTURES; REAL EVIDENCE STILL GATED (GAP-R2-08)

- Extractor re-run on the suite fixture: 3 VERIFIED + 4 direct
  declarations, 1 duplicate dropped — matches delivery.
- Oracle re-run (`tools/oracle_gradle.py`): **3/3 PASS**.
- The three fixtures are hand-authored inline strings
  (`tests/test_lock_graph_gradle.py:29-43`); no real Gradle output exists
  on this machine (CLI absent). Probes found two latent defects that real
  output would exercise immediately: **F-1 (`(n)` marker → VERIFIED edge,
  Medium)** and **F-2 (conflict+`(*)` combined marker, Low)** — both also
  present in the oracle, which mirrors marker semantics
  (`tools/oracle_gradle.py:61-72`), so oracle-extractor agreement cannot
  detect them. The delivery's implication that real Gradle evidence can be
  absorbed "with zero code changes" (§9.1) is therefore **not supported**;
  remediations must land first (see §4 R-1/R-2 plan).

### 2.4 Multi-root Maven aggregators + project-parented edges — VERIFIED WITH A DISCLOSURE REFINEMENT (F-5)

- appendOutput-style clean multi-module concatenation parses per-root
  correctly: each module's level-1 edges carry the correct per-module
  `root` qualifier (probe P6).
- Full console captures (`[INFO]` prefixes, plugin headers, `----`
  separators) **hard-fail EXTRACTION_ERROR** (`unparseable coordinate:
  'Scanning for projects...'`, probe P5). The delivery's "parses per-root"
  (§9.2) is true only for clean evidence files; the registered filename
  convention (`dependency-tree.txt`) plus clean-output requirement must be
  stated in the gap register. Gradle output tolerates console prose
  (`BUILD SUCCESSFUL` becomes a transient bogus configuration header —
  benign, disclosed here).
- Project-parented edges: Gradle `project :module` refs are counted
  (`unsupported`) and their children emit honest
  `UNRESOLVED / PROJECT_PARENT_UNSUPPORTED` edges
  (`analysis/lock_graph/gradle.py:142-148, 188-201`; pinned by
  `test_project_references_skipped_and_counted`). Maven manifests answer
  UNSUPPORTED envelopes, never edges (`maven.py:237-254`; registry
  `pom.xml`/`build.gradle`/`settings.gradle`, pinned by
  `test_registry_names_cover_r2_scope`,
  `tests/test_lock_graph_contract.py:98-107` — all 10 names pinned).

### 2.5 CycloneDX canonical PURL consistency — VERIFIED (single authority end to end)

- `reporting/cyclonedx_export.py` `_purl` now delegates to
  `scanner.purl` (f79c202, `:63-74`); `scanner/purl.py` verified as the
  one vocabulary: npm scoped `pkg:npm/%40scope/pkg@v`, npm unscoped
  `pkg:npm/name@v`, maven `pkg:maven/g/a@v`, whitespace/placeholder
  versions → `None` (probe P8).
- **Isolation of the disclosed behavior change** (fresh prodtest-corpus
  NodeGoat scan @ `9adbefc` vs the R2.1-final artifact
  `r21_bench_nodegoat`, same corpus): component sets equal (1,135=1,135);
  the **only** delta is 4 scoped component identities changing raw
  `@`→`%40` (14 string occurrences in `Security_CycloneDX.json`, 1:1
  base↔fresh); `dependencies[]` structure **identical after scoped
  normalization**; join summary identical on all nine keys (edges_seen
  3,856, matched 1,063, parented 681, 277, 77, unmatched 28, 14 root);
  `clean_report.json` occurrence counts identical. Cross-format checker
  PASS on both fresh scans (NodeGoat + Maven sandbox).
- Disclosure-accuracy note **F-8**: the delivery's "16 NodeGoat
  components" overstates the delta — measured 4 distinct components / 14
  occurrences. Substance correct; wording imprecise.
- Independent npm oracle (`tools/oracle_nodegoat.py`) on the fresh scan:
  **PASS — 0 wrong / 0 invented / 0 missing / 0 root mismatches / 0
  unbacked join stamps**.

### 2.6 "30 new tests" vs "+29 passing" — RECONCILED EXACTLY

Git-level count across `1bcd061..9adbefc -- tests/`: **30 `def test_`
lines added, 1 removed** — Maven 14, Gradle 12, `test_norm_pypi_matches_
join_identity` (F-2), `test_unparseable_version_never_satisfies_exclusions`
(F-1), `test_maven_contract_edges_resolve_single_purl_authority`
(exporter), and `test_registry_names_cover_r2_scope` (which **renames**
the removed `…_r2_1_scope` test). Net collected +29 = exactly the +29
passed (4,839→4,868), failed 27→27, skipped 67→67. The 30 red-first items
in V-009 (exporter "2" = 1 new def + 1 existing-def assertion update) tell
the same story. **No hidden skip, no missing test, no discrepancy in
substance.**

### 2.7 FND-03 compliance + regression failure identities — VERIFIED

- FND-03: all new extractor code slices through `analysis.spans`
  constants (`WINDOW_6/60/80`, `analysis/spans.py:51-80`); no raw
  magic-number window slices in `maven.py`/`gradle.py` (only computed
  `text[:idx]`, which is not a window constant). The R2.2f fix (9adbefc)
  is in place; oracles re-validated post-fix.
- Full regression re-run (independent, `pytest tests -q --tb=no -rf`,
  26:56): **4,868 passed / 27 failed / 67 skipped** — identical counts to
  the delivery. Failure-identity diff: my run == delivery
  `r22_failure_ids.txt` == R2.1 baseline `r21_failure_ids.txt`, **27/27
  identical, three-way, zero new regressions**.
- Count-parity suites (`test_parity_gate`, `test_report_count_parity`,
  `test_license_catalogue_parity`): **26 passed**. Cross-format PASS ×2
  fresh scans; RC-1 quarantine holding (Maven sandbox `dep=6/0` — zero
  fabricated transitive rows).

### 2.8 Poetry / uv / npm / Task 2–R1 contract preservation — VERIFIED

- Oracles re-run: Poetry DVAP **90/90 PASS**, uv flask **8/8 PASS**
  (through the registry, fresh process).
- npm: engine untouched (inventory §2.1); fresh NodeGoat scans reproduce
  the standing signatures exactly (same-corpus scan: 3,856 edges, join
  681/277/77/28/14; oracle PASS; crossformat PASS).
- Targeted suites: lock-graph + exporter 64 passed; uv/provenance/
  gemfile/report-fields 43 passed; parity 26 passed. R1 provenance and
  Gemfile DEPENDENCIES-stamp behavior unchanged.

---

## 3. Findings register

Severity vs impact, with exact sources. Facts are probe-verified in
`audit_output/r22_review/` (probes P1–P10); none was remediated — review
is read-only.

| ID | Severity | Where triggered | Summary | Evidence / source |
|---|---|---|---|---|
| F-1 | **Medium (latent)** | Real Gradle output only | `(n)` "not resolved" marker is silently stripped; the edge ships VERIFIED with the *requested* (never-resolved) version and no disclosure — violates the phase honesty contract when triggered. Docstring and commit 97328f3 claim "(c)/(n) … disclosed" — code discloses nothing. | `analysis/lock_graph/gradle.py:78` (strip, no qualifier), `:13-14` (docstring claim); probe P4; no fixture/test covers `(c)`/`(n)` |
| F-2 | Low (latent) | Real Gradle output only | Combined conflict+elision `-> 2.0.0 (*)`: the arrow split precedes the `(*)` strip, so `child_version` becomes `"2.0.0 (*)"`; purl authority refuses (whitespace) → honest UNRESOLVED downgrade, but a legitimate resolved edge is lost and a polluted version ships. The oracle shares the same marker semantics, so oracle-extractor agreement cannot catch it. | `analysis/lock_graph/gradle.py:80-84` (ordering); `tools/oracle_gradle.py:61-72`; probe P3 |
| F-3 | Low (systematic, no consumer today) | Every standard Maven edge | `classifier` is mis-derived from `parts[-3]`: on the standard 5-part scoped coordinate (`g:a:jar:v:compile`) it yields the packaging type — **all 297 real-tree edges carry `classifier:"jar"`** (duplicating `packaging`). Purl/fingerprint/join unaffected (classifier consumed nowhere — grep-verified). Suite pins only the 6-part case. | `analysis/lock_graph/maven.py:59-68`; `tests/test_lock_graph_maven.py:73-83`; probes P1/P2 |
| F-4 | Low (cosmetic) | Deep Maven/Gradle trees | `source_location` depth labels inflated on pipe-adjacent decoration prefixes (`|  |  ` → "depth 4", true 3): 63 real WebGoat lines, 36 edges mislabelled. Parentage unaffected (per-chain computed depths strictly increase; oracle PASS ×2 + 3/3). Same formula class in gradle (fixtures max depth 2 — latent). | `analysis/lock_graph/maven.py:103`, `analysis/lock_graph/gradle.py:67`; probe P2 |
| F-5 | Low (disclosure refinement) | Maven console captures | Full-console `dependency:tree` output hard-fails EXTRACTION_ERROR on `[INFO]`/separator/prose lines; only clean per-module / appendOutput-style files parse per-root. Delivery §9.2 needs this constraint registered. Gradle side tolerates prose as transient bogus configuration headers (benign). | probes P5/P6; `analysis/lock_graph/maven.py:84-108, 156-165` |
| F-6 | Low (process) | Full-collection pytest runs | Stale `audit_output/staging/tests/` copies (pre-R2.2) cause 3 basename-collision collection errors on naive `pytest` runs; prior sessions used the `tests` path argument. Recommend pruning the staging duplicates or pinning `testpaths`. | reproduced 2026-11-13 (3 collection errors; resolved by `pytest tests`) |
| F-7 | Cosmetic | — | Dead `_KNOWN_GRADLE_SCOPES` constant (`gradle.py:36`); unused `r2_f1=None` test parameter (`tests/test_lock_graph_poetry.py:360`); `pom.xml` answers with engine label `MAVEN_DEPENDENCY_TREE_V1` (`maven.py:241`). | read-verified |
| F-8 | Cosmetic (disclosure wording) | NodeGoat probe | Delivery §6 "16 NodeGoat components" — measured 4 distinct component identities / 14 occurrence strings (CDX only; other artifacts 0; clean_report identical). | §2.5 isolation diff |

**Not defects (checked and clean):** omitted-reference handling
(`- omitted for duplicate` tallied, never edged; note the verbose
`(version omitted for conflict …)` suffix degrades to UNRESOLVED with a
polluted version string — same defect class as F-2, Maven side, latent;
recommend folding into the F-2 remediation commit); `(*)`-only elision
keeps edges (P10); dedupe by identity with configuration merge;
`gradle.lockfile` membership-only envelope; deterministic output.

---

## 4. Gradle real-evidence validation plan (requested by Task 6/§2.3)

1. **Obtain** (GAP-R2-08): on any Gradle ≥7-equipped environment, run
   `gradle dependencies` on a real corpus (spring-petclinic is in the
   R2.0 corpus list) per configuration, redirected verbatim to
   `gradle-dependencies.txt` (registered filename — the registry
   dispatches on exact names only).
2. **Red-first remediations BEFORE the first real-evidence run**
   (findings F-1, F-2, Maven-side F-2-analogue, F-3, F-4 as ride-alongs):
   - `(n)` → disclose (`resolution_status=UNRESOLVED` or a dedicated
     qualifier); never VERIFIED; `(c)` → `constraint=true` qualifier.
   - Strip `(*)` from the *selected* side of `->` conflicts; keep the
     edge; disclose `subtree_elided`.
   - Align `tools/oracle_gradle.py` marker semantics in the same commit
     (it currently mirrors the defective behavior).
3. **Validate**: add fixture lines copied verbatim from the real output
   (including `(n)`, `(c)`, `-> x (*)`, multi-configuration repeats);
   oracle on real output (0 wrong / 0 missing); per-configuration dedupe
   verified on real multi-configuration output; full regression with
   failure-identity diff; npm byte-stability standing gate.
4. **Third source** (recommended): cross-check a sample of resolved
   versions against `gradle dependencyInsight` output — parentage
   algorithms are genuinely independent in the oracle, but marker
   semantics are mirrored, so a third resolution source closes the
   shared-assumption gap that F-1/F-2 exploited.

## 5. R2.3 readiness recommendation

**R2.3 (JavaScript: Yarn v1, pnpm) may proceed on approval**, with three
standing conditions:

1. **R-1:** F-1 (and F-2 + the Maven verbose-marker analogue) must be
   remediated red-first **before any real Gradle evidence is trusted** by
   the pipeline; register them in the gap register as
   must-fix-before-GAP-R2-08-closure. They do not gate R2.3 itself (they
   live in the Java extractors, not the JavaScript path).
2. **R-2:** keep the single-authority exporter vocabulary and the
   ecosystem-scoped join contract untouched; any Yarn/pnpm adapter must
   reuse `contract.build_edge` / `norm_*` patterns (R2.1 discipline) and
   pass the npm byte-stability gate.
3. **R-3:** carry the registry exact-filename convention and the F-5
   clean-evidence constraint into the R2.3 disclosures (YarnBerry
   gate/pnpm snapshot filenames).

## 6. Review limitations (honesty)

- Red-first sequencing of the six commits is accepted from commit
  messages + final-state green (verifying red at each parent would need
  checkouts — forbidden read-only).
- The parity *render* (~8 min full-artifact comparison) was not re-run;
  its unit suites (26 tests) were, and every fresh artifact reproduced
  byte-identically where a baseline exists.
- `data/.vuln_cache.json` (pre-existing dirty) gained cache entries from
  test/scan runs — same behavior as every prior validation session; no
  tracked file was modified by this review.
- Process incident disclosed: the first `mvn -DoutputFile` regeneration
  wrote its output next to the corpus pom (relative path semantics); the
  file was my own artifact and was removed immediately, corpus restored;
  regeneration redone with an absolute path.

## 7. Evidence index (this review)

`audit_output/r22_review/`: `full_regression_rerun.txt` (4,868/27/67),
`gen_edges.py` + `tmp/*_edges.json` (extractor dumps),
`probes.py` (P1–P10), `diff_nodegoat.py`, `scan_{maven,nodegoat,
nodegoat_prodtest}.txt`, `tmp/bench-fresh-regen.txt` (mvn regen),
`tmp/mvn-regen.log`. Fresh scan outputs: `data/outputs/r22_review_maven`,
`data/outputs/r22_review_nodegoat`, `data/outputs/r22_review_nodegoat_prodtest`.

— End of review. Stopping here per the standing gate: **awaiting explicit
approval for R2.3 (Yarn/pnpm).**
