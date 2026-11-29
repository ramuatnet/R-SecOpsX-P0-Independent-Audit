# R2.6 — Cross-Ecosystem Integration Validation · FINAL INTEGRATION REPORT

**Date:** 2026-11-15 · **Phase:** R2.6 (validation-only) · **Decision:** D-022 · **Validation:** V-016
**Verdict: R2.6 COMPLETE — all ten acceptance criteria PASS (ACCEPTED as delivered evidence); no source changes; no commits; awaiting explicit approval for any subsequent phase.**

---

## 1. Executive summary

R2.6 validated the complete multi-ecosystem dependency-graph architecture
(R2.1–R2.5.1) end-to-end without modifying a single production file:

- **W1** — one synthetic tree carrying all **11 approved lockfile formats**
  was scanned in **one walk**; the payload was compared against an
  **independently hand-authored expected graph**: **42/43 edges correct**,
  0 missing, 0 invented, 1 disclosed discordance = the **registered latent
  finding F-1** (Gradle `(n)` marker) reconfirmed exactly as predicted.
  Deterministic (run2==run3 edge sets and fingerprints), no
  cross-ecosystem contamination, ambiguous candidates fully disclosed,
  provenance preserved.
- **W2** — **21 real/tool-generated benchmarks** re-scanned through the
  **complete scan pipeline** (not extractor-direct): **every recorded
  R2.1–R2.5.1 baseline reconciled exactly** (NodeGoat 681/277/77/14;
  Yarn 1114/1045/2309/3794; Poetry 90; uv 8; Maven 131/166; railsgoat
  246=232V/10A/4U; Rust 125; corpus 2/3; CPM 200/112). Every count
  difference explained (§11).
- **W3** — cross-format sweep (JSON / CycloneDX / SPDX / Excel / PDF /
  HTML) on **24 payloads**: **zero non-PDF failures**; the committed Task 6
  checker passes on every full-format payload; PDF tier demonstrated on the
  3 full-format scans (largest real corpus included).
- **W4** — all **10 vulnerability-intelligence payload capabilities**
  demonstrated on synthetic + 2 real payloads (capability, not accuracy;
  RCMSP untouched).
- **W5** — full regression **5,009 passed / 27 failed / 67 skipped,
  failure identities 27/27 byte-identical** to the established baseline;
  targeted suites green (258+8); **npm engine byte-stability re-proven**
  against the stored R2.3 artifact; tag `r1-validated-20261112` and
  ancestry intact.

**No new defects.** One registered latent finding reconfirmed (F-1);
validation-instrument corrections (§12) were fixture/target issues in the
R2.6 instruments, not code defects.

## 2. Repository integrity and commit ancestry

| Check | Result |
|---|---|
| Branch | `feature/r2-multiecosystem-graph` @ `cc28ddb8562563ca6eb135bba6aca3c6e8d19aa3` — == approved baseline exactly |
| Baseline ancestry | `git merge-base --is-ancestor cc28ddb8 HEAD` → TRUE (baseline IS HEAD) |
| Tag | `r1-validated-20261112` → `c350b07` intact |
| Working tree | Pre-existing dirty (`data/.vuln_cache.json`, already dirty pre-phase) + untracked preserved; **no resets/cleans** |
| Commits / merges / pushes | **ZERO** — no source changes anywhere in R2.6 |
| Validation tooling | All instruments + artifacts under `audit_output/r26/` (outside production source and test paths, per §7) |
| Runtime cache note | `data/.vuln_cache.json` appended by scans (`b02dce91…` → `5b49119…`); `data/.maven_pom_cache.json` created by the Maven scans — same runtime-cache behavior as every prior phase, no source impact |

## 3. Ecosystem coverage matrix

| # | Ecosystem | Edge format (registry dispatch) | Envelope/membership formats | Evidence tier | W1 | W2 |
|---|---|---|---|---|---|---|
| 1 | npm (package-lock) | `package-lock.json` (v2/v3 only, standing) | `package.json` membership | REAL | ✅ | ✅ NodeGoat, juice-shop, crAPI, wrongsecrets, semkernel |
| 2 | Yarn v1 | `yarn.lock` | `package.json` membership | REAL (4 corpora) | ✅ | ✅ sk1/sk2/oa/auto |
| 3 | pnpm | `pnpm-lock.yaml` (v5.4/6.0/6.1/9.0) | — | TOOL-GENERATED (import); project-committed **NOT_ESTABLISHED** | ✅ | ✅ probe (disclosed) |
| 4 | Poetry | `poetry.lock` | `poetry.lock` membership | REAL | ✅ | ✅ DVAP |
| 5 | uv | `uv.lock` | `uv.lock` membership | REAL | ✅ | ✅ flask |
| 6 | Maven | `dependency-tree.txt` | `pom.xml` membership/manifest | REAL (tool-generated trees) | ✅ | ✅ BenchmarkJava, WebGoat |
| 7 | Gradle | `gradle-dependencies.txt` | `build.gradle`/`settings.gradle`/`gradle.lockfile` manifests | SYNTHETIC only (CLI absent — **GAP-R2-08**; F-1 `(n)` latent) | ✅ | fixture-only (disclosed) |
| 8 | Go | `go-mod-graph.txt` | `go.mod` declarations, `go.sum` membership | REAL envelopes; graph tier **NOT_GENERATABLE** (GAP-R2-08) | ✅ | ✅ crAPI, wrongsecrets (envelopes+membership) |
| 9 | Rust/Cargo | `Cargo.lock` (formats 1–4) | `Cargo.toml` manifest tallies | REAL | ✅ | ✅ project lock 125, corpus, argip manifests |
| 10 | Ruby/Bundler | `Gemfile.lock` (GEM/GIT/PATH/PLUGIN provenance) | `Gemfile` manifest; `Gemfile.lock` membership (GIT/PATH/PLUGIN specs excluded per D-005 follow-up) | REAL | ✅ | ✅ railsgoat, corpus×2 |
| 11 | .NET/NuGet | `packages.lock.json`, `project.assets.json` | `packages.config`, `Directory.Packages.props` (CPM) | REAL props (200/112); lock tiers fixture-only (0 real lockfiles — disclosed) | ✅ | ✅ semkernel, autogen |

**11/11 edge formats dispatched in one walk (W1); 11/11 re-scanned through
the full pipeline (W2, with the disclosed tier limits above).**

## 4. Synthetic benchmark results (W1)

Fixture tree: `audit_output/r26/synthetic_tree/` (11 formats, nested dirs,
labelled SYNTHETIC). Expected graph: `audit_output/r26/expected/
expected_graph.json` — **independently hand-authored before comparison**.

| Evidence source | Expected | Actual | Correct | Wrong | Missing | Invented |
|---|---|---|---|---|---|---|
| NPM_LOCKFILE_DEPENDENCIES | 7 | 7 | 7 | 0 | 0 | 0 |
| YARN_ENTRY_DEPENDENCIES | 2 | 2 | 2 | 0 | 0 | 0 |
| PNPM_SNAPSHOT_DEPENDENCIES | 2 | 2 | 2 | 0 | 0 | 0 |
| MAVEN_DEPENDENCY_TREE | 6 | 6 | 6 | 0 | 0 | 0 |
| GRADLE_DEPENDENCIES | 2 | 2 | 1 | **1 (F-1, disclosed)** | 0 | 0 |
| GO_MODULE_GRAPH | 6 | 6 | 6 | 0 | 0 | 0 |
| CARGO_LOCK_DEPENDENCIES | 5 | 5 | 5 | 0 | 0 | 0 |
| BUNDLER_LOCK_SPECS | 5 | 5 | 5 | 0 | 0 | 0 |
| NUGET_LOCK_TARGETS | 3 | 3 | 3 | 0 | 0 | 0 |
| POETRY_PACKAGE_DEPENDENCIES | 4 | 4 | 4 | 0 | 0 | 0 |
| UV_REQUIRES_DIST | 1 | 1 | 1 | 0 | 0 | 0 |
| **Total** | **43** | **43** | **42** | **1** | **0** | **0** |

Scenario classes validated: direct+transitive chains per ecosystem;
multiple parents (go protobuf×2, nuget NTransB×2); multiple versions (npm
lodash, go olddep, cargo cserde); duplicates (npm nested, yarn selector
dup); AMBIGUOUS with full candidate sets (cargo bare-name ×2, ruby `>=`
range ×2, poetry range ×2); UNRESOLVED children (npm ghost-child via
`UNRESOLVED_FROM_TOPOLOGY`, ruby absent-spec, poetry absent-lock); Gradle
`(n)` marker; parent-child identity matching (purls) with parent/child
provenance (cargo registry/git/path, ruby registry/path — PATH edge
carries `source_kind=path` on BOTH ends); deterministic fingerprints
(run2==run3; **all 38 VERIFIED fingerprints unique; non-VERIFIED mint no
fingerprint** per the contract's pinned no-fingerprint rule); no
cross-ecosystem contamination (npm/maven `lodash` and maven/gradle
`shared` collisions stay distinct; **zero cross-ecosystem parent purls**);
heuristic candidates count=0, no leaks.

Standing semantics documented (not defects): npm root-declared edges
(parent=null, join `root_declared_only`); npm ghost-child carries
`confidence=VERIFIED` + `resolution_status=UNRESOLVED_FROM_TOPOLOGY`
(standing npm-engine convention since Task 2/3 — the join correctly skips
it via `skipped_incomplete_identity`, so nothing is fabricated downstream);
Maven project-root parents (matches the R2.2 BenchmarkJava baseline, 41
root edges); graph-only formats (`dependency-tree.txt`,
`gradle-dependencies.txt`, `go-mod-graph.txt`) provide relationships, not
membership; `packages.lock.json` membership = `dependencies` section only.

**W1 VERDICT: PASS** (1 disclosed F-1 discordance; instrument log
`r26/logs/w1_check_final.log`).

## 5. Real-corpus benchmark results (W2)

21 scan targets through `python main.py <target>` (full pipeline). Per-
benchmark evidence: `r26/results/w2_<name>_summary.json` (inputs + SHA-256,
command, exit code, counts, join, provenance, vulns, artifacts); logs
`r26/logs/w2_*.log`.

| Benchmark | Evidence class | Edges by source (V/A/U) | SBOM | Baseline | Reconciliation |
|---|---|---|---|---|---|
| NodeGoat (npm) | REAL | NPM 3856 (3856/0/0) | 1091 npm (46 D/1045 T) | 681/277/77/14 join; 1091 sbom | **EXACT** — join matched 1063, parented 681, ambiguity 277, versions 77, root 14, unmatched 28 |
| juice-shop (npm) | REAL | 0 (no committed lockfile) | 166 npm | 166 sbom, 0 edges, 0 leaks | **EXACT** |
| pnpm probe | TOOL-GENERATED | NPM 3856 + PNPM **1365 (1360/0/5)** | 1091 | R2.3: pnpm 1365, oracle 1365/1365 | **EXACT per-source**; join shifts explained (§11-A) |
| Yarn sk1/sk2/oa/auto | REAL | 1114 (1084/2/28) · 1045 (1018/2/25) · 2309 (2207/67/35) · 3794 (3696/86/12) | 370/321/1183/1643 | R2.3 review table | **EXACT on all four** |
| DVAP (poetry) | REAL | POETRY 90 (90/0/0) | 75 pypi | R2.1: 90/90, 75 sbom | **EXACT** |
| flask (uv) | REAL | UV 8 (8/0/0) | 99 pypi | R2.1: 8/8 | **EXACT** |
| BenchmarkJava tree | TOOL-GENERATED (real `mvn dependency:tree`) | MAVEN 131 (131/0/0) | 6 maven | R2.2: 131/131 | **EXACT** |
| WebGoat tree | TOOL-GENERATED (byte-identical copy, sha `3235d57e…`) | MAVEN 166 (166/0/0) | 0 (no pom in input) | R2.2: 166/166 | **EXACT** |
| crAPI | REAL | NPM 3714 | 1675 (npm 1586, pypi 56, **golang 33**) | R2.4: community 19/8/11 + gateway 3/0/3 | **EXACT** — golang go.mod membership 22 = 19+3 |
| wrongsecrets | REAL | NPM 2002 | 747 (npm 622, maven 49, **golang 76**) | R2.4: aws/azure/gcp 35/35/36 | **EXACT** — 36 unique go.mod identities after service dedup, +40 go.sum |
| railsgoat | REAL | BUNDLER **246 (232/10/4)**, provenance on 246/246 | 197 rubygems (52 D/145 T) | R2.5(.1): 246=232V/10A/4U; Task 6 sbom 197 | **EXACT** |
| semantic-kernel dotnet | REAL | NPM 2181 + YARN 2159 (2102/4/53) | 689 (**nuget 200**, npm 481, pypi 8) | R2.5: CPM 200 | **EXACT** nuget tier; npm/yarn tiers = new R2.6 measurement (no prior baseline) |
| autogen dotnet | REAL | 0 edges (props tallies) | **112 nuget** | R2.5: 112 | **EXACT** |
| project rust/ | REAL | CARGO **125 (125/0/0)** | **65** crates.io | R2.4: 125/125, 65 pkgs | **EXACT** |
| corpus crates | REAL (test corpus) | 0 (declared envelope) | 1 | R2.4 envelope | **CONSISTENT** |
| corpus ruby vulnerable | REAL | BUNDLER 2 (2/0/0) | 3 | R2.5: 2 V / membership 3 | **EXACT** |
| corpus rails_stack | REAL | 0 | 3 | R2.5: membership 3 | **EXACT** |
| argip rust | REAL | 0 (4 Cargo.toml envelopes dispatched) | 0 | R2.4 tallies (collector 17 inherited) | **EXACT** — collector tallies reproduced (22 declarations, 17 inherited) |

Two instrument-error scans (corrected, preserved for the record): `DVAP-main`
(wrong project — no poetry.lock; correct target `Damn-Vulnerable-
RESTaurant-API-Game-main` re-scanned above) and `audit_output/evidence/
maven` (evidence files carry project-specific names `benchmarkjava-tree.txt`
/ `webgoat-tree.txt`; the registry dispatches exact `dependency-tree.txt` —
prepared scan-input dirs used instead, matching R2.2 practice).

**W2 VERDICT: PASS — every available real benchmark rescanned; every
baseline reconciled exactly; no evidence tier silently upgraded.**

## 6. Evidence classification (kept strictly separate)

| Class | Items |
|---|---|
| REAL project evidence | NodeGoat, juice-shop, yarn×4 probes (committed locks), DVAP poetry.lock, flask uv.lock, crAPI, wrongsecrets, railsgoat, semantic-kernel/autogen props, project Cargo.lock, corpus locks, argip Cargo.tomls |
| TOOL-GENERATED evidence | BenchmarkJava/WebGoat `mvn dependency:tree` (committed R2.2 evidence); pnpm probe (pnpm 11.10.0 `import` of NodeGoat lock — **project-committed pnpm NOT_ESTABLISHED**) |
| SYNTHETIC fixtures | the W1 tree (11 formats); the R2.2 Gradle fixture (CLI absent) |
| Environmentally unavailable | Go `go mod graph` artifacts and `cargo metadata` (no CLIs — GAP-R2-08); .NET real lock-tier files (0 in corpus); pnpm project-committed lockfile; Gradle real CLI evidence |

No success percentage mixes these classes. Counts are reported per class.

## 7. Cross-format comparison (W3)

Instruments: committed Task 6 checker (`tools/crossformat_check.py`,
unmodified) + R2.6 additions (`r26/w3_crossformat.py`). 24 payloads swept.

| Payload group | Result |
|---|---|
| Full-format payloads (W1 synthetic, NodeGoat, railsgoat — PDFs rendered) | **PASS** — Task 6 checker PASS on every assertion (CDX refs, Excel rows/parents, PDF presence/pages, HTML subset, summaries) |
| 20 `--no-pdf` payloads (all remaining W2 scans) | **PASS on every assertion except PDF presence** (0 non-PDF failures) — PDFs not generated by instrument choice (disclosed §9) |

Mandatory checks across all 24 payloads: **no dangling CDX refs (0)** ·
**no invented CDX relationships (0; parents render only for definitive
rows)** · **no duplicate canonical components** · **no missing VERIFIED
relationships (CDX covers contract edges; Excel parents match)** ·
**count parity JSON=CDX=SPDX exactly** (1091=1091=1091 NodeGoat;
197=197=197 railsgoat; 35=35=35 synthetic) · **no cross-ecosystem identity
collisions (0)** · **no heuristic candidates leaking into canonical SBOM
(0 everywhere)**. Ecosystem attribution exact across formats (purl
prefixes match JSON ecosystems; e.g. synthetic payload cargo/gem/npm/
nuget/pypi = 7/4/14/1/9 in JSON, CDX and SPDX alike).

Format-specific disclosures (documented, not normalized away): SPDX
carries a relationships section limited to the disclosed payload-only
parentage subset (Task 6 check pins this); CDX `?` purl prefixes =
metadata/subdocument refs without package purls; pnpm-family members
report ecosystem `npm` by design (yarn/pnpm extractors use the npm
ecosystem string; `evidence_source` is the per-format attribution
authority).

**W3 VERDICT: PASS** (logs `r26/logs/w3_*.log`).

## 8. Vulnerability-intelligence payload capability (W4)

Capability validation only — **not** an accuracy claim; no scoring-policy
or RCMSP change. Instrument `r26/w4_payload_capability.py`; runs on W1
synthetic, NodeGoat, railsgoat (logs `r26/logs/w4_*.log`).

| # | Capability | Synthetic | NodeGoat (real) | railsgoat (real) |
|---|---|---|---|---|
| 1 | Direct vs transitive vuln classification | 2 vuln-bearing (T) | 9 Direct / 122 Transitive vuln-bearing | 11 Direct / 27 Transitive |
| 2 | Dependency depth | 35/35 populated | 1091/1091 | 197/197 |
| 3 | Multiple introduction paths | 17 records | 727 records | 125 records |
| 4 | Multiple parents | 3 identities | 1063 identities | 41 identities |
| 5 | Multiple package versions | 4 identities | 198 identities | 4 identities |
| 6 | Ambiguous parent relationships | 1 join ambiguity; 3/3 edges disclose candidates | 277 join ambiguities | 39 join ambiguities; 10/10 edges disclose candidates |
| 7 | Reachability evidence fields | all 6 fields populated on every record | 26 records carry reachability evidence | all populated (static tier) |
| 8 | Vuln→package association | 9 associations | 131 packages / 312 associations | 38 packages / 226 associations |
| 9 | Evidence provenance | field_provenance 35/35 | 1091/1091 | 197/197 |
| 10 | Confidence/uncertainty + heuristic separation | VERIFIED/AMBIG/UNRES vocabulary; 0 candidates, 0 leaks | 3856 VERIFIED; 0 leaks | 232V/10A/4U; 0 leaks |

**W4 VERDICT: PASS — the payload preserves everything the task lists;
reachability accuracy is explicitly NOT claimed.**

## 9. Architecture invariant results (W5 standing gates)

| Gate | Result |
|---|---|
| Graph contract (VERIFIED requires evidence; AMBIGUOUS mints no arbitrary parent; UNRESOLVED disclosed; unsupported formats not guessed; parent-edge ≠ root-path) | PASS (W1 + all W2 payloads + suites) |
| One PURL authority / ecosystem-scoped join / deterministic fingerprints / multi-version distinction / no fabrication | PASS (W1 contamination checks; join summaries; fingerprint audit) |
| npm engine byte-stability | **PASS** — double-run byte-identical; **canonical-identical to the stored R2.3 artifact** (`r23_review/npm_edges.json`, 1928 edges, sha256 `67e638d8…`; only the `source` path field differs when input path differs — content identical, fingerprints identical) |
| R1/R2 integration invariants + SBOM counts + CycloneDX consistency + report-count parity | PASS (Task 6 checker + w3 sweeps + parity suites inside regression) |
| Targeted ecosystem suites | **258 passed** (15 modules: 11 lock-graph suites + join + CDX-ref + FND-03 + quarantine-join) + 8 Gemfile-lock classification = 266, **0 failures**. Note: the historical "265 targeted" composition is not recorded verbatim in the ledgers; the count is pinned instead by the full-regression total below (5,009 == R2.5.1's 5,009, so zero test-definition changes) |
| Full regression | **5,009 passed / 27 failed / 67 skipped** (18:58) |
| Failure-identity diff | **27/27 byte-identical to the established baseline** (`task6_failure_ids.txt`; normalized hash `f62c7e25…`) — 0 new, 0 disappeared, 0 changed |
| Deterministic output | W1 run2==run3 edge sets and fingerprints identical; npm edges stable across phases |

## 10. Regression results and failure-identity comparison

Baseline `audit_output/logs/task6_failure_ids.txt` (27 identities) vs R2.6
run `r26/logs/w5_failure_ids_norm.txt`: **identical set** (diff empty).
Every one of the 27 pre-existing failures is a known, registered pre-R2
identity (corpus replay, privacy, supply-chain trust, fuzz targets,
self-SBOM, dead-code CI, span layer, dead-code guard, G035 register,
AIBOM conformance) — unchanged by R2.1–R2.6. Reconciliation: 5,009 passed
== R2.5.1 delivery count exactly; targeted suites 0 failures.

## 11. Baseline count reconciliation (every delta explained)

Exact matches: NodeGoat join/sbom; juice-shop; pnpm 1365; yarn×4; poetry
90; uv 8; Maven 131/166; railsgoat 246+197; CPM 200/112; Rust 125/65;
corpus 1/2/3; argip tallies. Deltas observed and explained:

- **A — pnpm_probe join (678 parented vs NodeGoat's 681; ambiguity
  286 vs 277):** the probe dir carries BOTH npm and pnpm lock
  representations of the same project; the join indexes both VERIFIED
  sets. pnpm's resolution adds alternative parent candidates for a few
  records, so the ambiguity policy classifies those records as
  ambiguous (no path minted) instead of parented. Per-format tallies are
  exact (npm 3856, pnpm 1365). Expected contract behavior for dual
  evidence — disclosed, not a defect.
- **B — wrongsecrets golang SBOM 76 vs R2.4 per-service 35+35+36:**
  membership is per unique identity across services (dedup), not per
  service tally; 36 unique go.mod identities + 40 go.sum-only. crAPI:
  22 = community 19 + gateway 3 exactly, +11 go.sum-only.
- **C — semkernel npm/yarn edges (2181/2159) and npm sbom 481:** the
  R2.5 baseline covered the nuget tier only; these are new R2.6
  measurements with no prior baseline to reconcile (recorded).
- **D — maven_wg sbom 0 / maven_bj sbom 6:** membership requires
  `pom.xml`; the WG input dir intentionally contains only the tree file.
- **E — corpus_crates 0 edges:** the corpus Cargo.lock answers with the
  disclosed declared envelope (R2.4 baseline), membership 1.
- **F — autogen/semkernel props 0 edges:** CPM props are declaration
  tallies, never edges (R2.5 baseline); the tallies land as SBOM
  membership (112/200) — exact.

## 12. Findings (severity, exact references)

- **F-R6-1 (reconfirmation of registered F-1, Medium latent):** Gradle
  `(n)` marker yields an exact-version VERIFIED edge
  (`r26/logs/w1_check_final.log`, GRADLE_DEPENDENCIES gd-c→gd-d
  VERIFIED; correct contract answer = any non-VERIFIED state). Source:
  `analysis/lock_graph/gradle.py` (unchanged since R2.2f). Downstream:
  none beyond the parent-identity semantics; remediation stays gated
  behind the F-1 red-first approval (GAP-R2-08 closure prerequisite).
  **No fix applied under R2.6 (validation-only).**
- **No new code defects found** in any W1–W5 check.
- **Validation-instrument corrections (not code defects):** W1 fixture
  v2 (PATH-section child constraint written with an operator — Bundler
  never emits bare pins as declarations; initial fixture's bare pin was
  correctly parsed as an instance); W2 target corrections (§5);
  `w3_crossformat.py` purl-prefix parsing fix (instrument-only).

## 13. Outstanding limitations (all preserved, none upgraded)

1. pnpm project-committed real-world benchmark **NOT_ESTABLISHED**
   (tool-generated import evidence only).
2. Go native `go mod graph` artifacts **NOT_GENERATABLE** (no `go` CLI —
   GAP-R2-08); graph tier synthetic/fixture-validated.
3. Rust `cargo metadata` artifacts **NOT_GENERATABLE**; Cargo.lock tier
   real-validated.
4. .NET lock-tier real-corpus evidence **not available** (0 real
   packages.lock.json/project.assets.json in corpus); props/CPM tier
   real-validated (200/112).
5. Gradle `(n)` marker F-1 unresolved (reconfirmed by W1); real Gradle
   evidence stays gated.
6. csproj not registry-dispatchable (disclosed R2.5).
7. npm membership/edges: package-lock v2/v3 only.
8. Membership-tier semantics: graph-only formats carry relationships, not
   membership; nuget membership = `dependencies` section; Gemfile
   GIT/PATH/PLUGIN membership excluded (D-005 follow-up); npm root-declared
   records stay Transitive without a manifest.
9. Reachability = static-table capability (GAP-03); W4 demonstrates
   payload capability, not reachability accuracy.
10. R2.6 PDF cross-format tier demonstrated on 3 full-format payloads
    (W1 synthetic, NodeGoat, railsgoat); 20 W2 scans ran `--no-pdf` by
    instrument choice (runtime), all non-PDF assertions green.

## 14. Final readiness verdict

**R2.6 COMPLETE — ACCEPTED as delivered evidence.** Acceptance criteria
(§5 of the authorization): 1 ✅ 11/11 synthetic formats independently
validated · 2 ✅ every available real benchmark rescanned with documented
limitations · 3 ✅ cross-format consistency passes · 4 ✅ payload
capabilities demonstrated · 5 ✅ standing invariants pass · 6 ✅ npm
byte-stability preserved · 7 ✅ zero new regression failures (27/27
identical) · 8 ✅ every count difference reconciled · 9 ✅ every
limitation documented · 10 ✅ evidence-based verdict.

R2 (R2.0 roadmap) is now **fully closed**: all roadmap phases R2.1–R2.6
delivered and validated. The multi-ecosystem dependency-graph
architecture (11 formats, one walk, one contract, one join) is
validated end-to-end at integration commit `cc28ddb8562563ca`.

## 15. Recommended next phase

Awaiting explicit approval. Candidate next actions (separate approvals
required): (a) **R3** per the R2.0/Roadmap succession (production
hardening: F-1 Gradle red-first remediation as GAP-R2-08/F-1 closure
prerequisite; D-005 GIT/PATH/PLUGIN Gemfile membership; pnpm real-world
committed benchmark establishment); (b) production-integration /
push decision for `feature/r2-multiecosystem-graph` @ `cc28ddb`;
(c) disposition of the residual `fix/r251-ruby-defects` branch pointer;
(d) F-R4-A/B/C + F-R5-1R Low hygiene batch. **R2.6 stops here.**

---

## Evidence index (preserved)

- Instruments: `audit_output/r26/{w1_check,w2_rescan,w2_followups,w3_crossformat,w4_payload_capability}.py` + `expected/expected_graph.json` + `synthetic_tree/` (11 fixtures, SYNTHETIC-labelled)
- Logs (40 files): `audit_output/r26/logs/` (w1_scan_run1-3, w1_check, w2_×22, w2_reconcile, w3_×3, w4_×3, w5_full_regression, w5_failure_ids_norm)
- Scan outputs (24 payload dirs + input hashes): `audit_output/r26/results/` (w2_*_summary.json per benchmark with SHA-256 of every evidence file; payload payload hashes: W1 run2 `4ffe3d07…`, nodegoat `1a54e042…`, railsgoat `1102e007…`)
- Baselines referenced: R2_1/R2_2/R2_3/R2_4/R2_5 delivery + final-review reports; `audit_output/logs/r23*/r24/r25*` oracle artifacts; `task6_failure_ids.txt`
