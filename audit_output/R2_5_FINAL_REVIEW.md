# R2_5_FINAL_REVIEW.md
## R2.5 Final Review — Ruby/Bundler and .NET/NuGet Verified Dependency Graph Extraction · 2026-11-14

**Review mode:** strictly read-only (`V-014`). No source/test/fixture
changes, no commits, no branches, no merges, no pushes. All evidence
independently re-derived at HEAD `fa27704`: the full regression was
re-run inside this review (19:22), all 7 real-corpus oracle runs were
reproduced, and the mandated behaviors were probed directly rather than
trusted from the delivery report.

---

## 1. Executive verdict

**ACCEPTED-QUALITY — R2.6 READY FOR APPROVAL, with one High finding
(F-R5-1) that requires a bounded remediation before any Gemfile.lock
carrying a PLUGIN section is scanned in production paths, and two Medium
findings (F-R5-2, F-R5-3) that affect provenance precision and
platform-variant resolution but never fabricate edges.**

The Ruby specs tier is genuinely real-world validated (railsgoat's
737-line Bundler output, 246 edges with exact oracle agreement); the .NET
lock tiers are correctly disclosed as fixture-validated (zero real
lockfiles in the corpus) with real envelope validation on the CPM
catalogs. The full-regression failure set is byte-identical to the
27-baseline and nothing established was modified beyond registry
dispatch.

---

## 2. Commit and repository integrity

| Item | Result |
|---|---|
| Commits | `f4e7dca3c63520ed…` (R2.5a Ruby) and `fa277047e0fbaa5f…` (R2.5b .NET) on `feature/r2-multiecosystem-graph`, parent `952ab20` (R2.4b) — linear, no rewrites |
| Changed-file inventory | f4e7dca: rubygems.py (+382), rubygems tests (+386), oracle_rubygems.py (+306), registry.py (+6), pin test (+1). fa27704: nuget.py (+335), nuget tests (+370), oracle_nuget.py (+175), registry.py (+9), pin test (+2). Scope matches the approved R2.5 mandate |
| Preservation | R1 tag `r1-validated-20261112` → `c350b07` ✓; R2.4 Go/Rust files last touched by their own R2.4 commits ✓; R2.3 files untouched ✓ |
| Established behavior | registry.py (+27 across the two commits) is the ONLY modified existing file; all extractors/tests/oracles for npm/Yarn/pnpm/Poetry/uv/Maven/Gradle/Go/Cargo unchanged |
| Pre-existing state | `M data/.vuln_cache.json` and untracked corpora preserved |

---

## 3. Ruby/Bundler findings

**Verified correct (probes + real evidence):**
- Resolved-universe edge semantics: constraints resolved against every
  GEM+GIT+PATH instance; VERIFIED unique / AMBIGUOUS candidates /
  UNRESOLVED none ✓.
- Multi-clause constraints on real data: railsgoat carries
  `>= 1.15.7, != 1.16.7, … != 1.16.0` (9 clauses) — parsed and evaluated
  correctly ✓.
- Pessimistic operator: the local mapping implements RubyGems'
  second-to-last-segment bump for 2/3/4-segment forms (`~> 3.17.0.2`
  from the real corpus → `>=3.17.0.2,<3.17.1.0`) ✓; zero-major handled
  by explicit conjunction ✓.
- GIT/PATH/GEM section provenance on parent edges ✓ (probed mixed-
  section file: cross-section resolution works, membership exact).
- Orphan constraints counted invalid, never guessed ✓; empty-version
  spec lines rejected and disclosed ✓.
- DEPENDENCIES/PLATFORMS tallies and the R1/W3 (GAP-09) membership fix
  left untouched ✓.

**F-R5-1 (High): PLUGIN section crashes the extractor.**
`analysis/lock_graph/rubygems.py` header branch maps provenance via
`{"GEM": …, "GIT": …, "PATH": …}[section]` while `_SECTIONS` also
contains `"PLUGIN"` — any Gemfile.lock carrying a PLUGIN section (a real
Bundler feature) raises `KeyError: 'PLUGIN'` out of `extract()`
(probe-verified). main.py's per-file handler converts it to an
EXTRACTION_ERROR envelope with the WRONG engine attribution
(`NPM_LOCK_GRAPH_V2`). No edge fabrication, but discovery of such files
degrades to a crash-disclose instead of a clean envelope.

**F-R5-2 (Medium): child-side source provenance lost on cross-section
edges.** probe: a GEM-spec parent depending on a GIT-sourced and a
PATH-sourced gem produces edges carrying only the parent's
`source_kind=registry`; the resolved child's git/path provenance is
dropped (same defect class as R2.4's F-R4-B). Identity correctness is
unaffected (exact name@version), but "GIT/PATH sources … parent-edge
provenance" is only fully honored parent-side.

**F-R5-3 (Medium): platform-variant constraints misclassify as
AMBIGUOUS.** The shared matcher's numeric-prefix approximation strips
platform suffixes on BOTH constraint and candidate: an EXACT
platform-constrained declaration (`= 1.14.0-x86_64-linux` against
`1.14.0-x86_64-linux` + `1.14.0-arm64-darwin`) probes as AMBIGUOUS with
both candidates — the exact constraint names one variant. Real corpus
impact: railsgoat carries 60 platform-suffixed spec lines; **all 10 real
AMBIGUOUS edges are platform-family collapses** (nokogiri ×9, ffi ×9
variants). For RANGE-constrained declarations the AMBIGUOUS verdict is
semantically defensible (the lockfile lists 12 PLATFORMS and cannot say
which variant a consumer uses) — no fabricated edges, only reduced
VERIFIED precision. The oracle shares the numeric-prefix convention, so
agreement cannot catch this (the R2.2/F-2 lesson applies).

**F-R5-4 (Info):** the `BUNDLED WITH` version line is counted as an
invalid record (cosmetic tally inflation; probed).
**F-R5-5 (Info):** nested constraint lines (never produced by real
Bundler output) attach to the nearest shallower parent — a disclosed
heuristic, synthetic-fixture-only.

---

## 4. .NET/NuGet findings

**Verified correct (probes + real evidence):**
- packages.lock.json / project.assets.json `targets` extraction: exact
  `Package/Version` child identities → VERIFIED on universe membership ✓.
- Target-framework separation: the same parent under two TFMs yields two
  edges with distinct `target_framework` qualifiers ✓; TFM keys with
  commas (`.NETCoreApp,Version=v6.0`) handled ✓.
- CPM version overrides: the targets keys carry the POST-override
  resolved versions (`Serilog/2.13.0` against a requested `[2.12.0,)`)
  and CentralTransitive is tallied ✓ — disclosed that recorded versions
  are post-restore.
- Multi-version: two `Lib` instances → two distinct VERIFIED edges ✓.
- Project references: parent-type `project` skipped AND child-side
  project-referenced keys skipped (both counted in
  `project_refs_skipped`) ✓ — the child-side skip was hardened after an
  initial probe caught edges to project-typed targets.
- Runtime assets: counted (`runtime_targets` files), never edges ✓.
- contentHash provenance travels on edges ✓.
- Ambiguity: structurally absent (instance-exact evidence, like pnpm) —
  documented ✓.
- packages.config membership-only; Directory.Packages.props CPM
  Include/Update tallies; csproj arbitrary-named → membership-parser
  territory, disclosed ✓.

**Evidence-tier classification:** 0 real packages.lock.json /
project.assets.json exist in the corpus (survey-verified) — the lock
tiers are fixture-validated and the delivery report states this plainly;
the REAL .NET evidence (packages.config, autogen CPM 112,
semantic-kernel CPM 200) validates the envelopes. No fixture result is
represented as real-world lockfile validation anywhere in the delivery
or the extractor limitations ✓.

---

## 5. Oracle independence and reproduction

- Shared symbols: Ruby oracle — zero overlap beyond stdlib; NuGet oracle
  — shares only `ET` (xml.etree file decoding, same file-format
  necessity as `tomllib` in R2.4; precedent oracle_poetry). Identity
  splitting, pessimistic intervals, resolution and tallies are
  independently implemented (token walk vs regex variants).
- Real-corpus reproduction (this review, at HEAD): **Ruby 4/4 PASS**
  (railsgoat 246 edges exact; corpus locks; Gemfile envelope) and
  **.NET 3/3 PASS** (packages.config, autogen CPM, semantic-kernel CPM)
  — **7/7 total**.

---

## 6. Test and regression evidence

| Check | Result (this review) |
|---|---|
| Targeted suites (12 ecosystems + join/CycloneDX/FND-03) | 258 passed |
| npm byte-stability | double-run sha256 `682e6cae…` — identical to the R2.3-era hash |
| Ruby determinism | real railsgoat double-run sha256-identical `e73d1c65…` |
| PURL authority | `pkg:gem/…` and `pkg:nuget/…` via scanner.purl (authority-pinned) |
| Full regression (independent re-run, 19:22) | **5,002 passed / 27 failed / 67 skipped** |
| Failure identities vs baseline | **27/27 identical, 0 new, 0 gone** |
| FND-03 | global test green (both new modules use named spans; WINDOW_10/WINDOW_M2 added additively) |
| Cross-format consistency | CycloneDX ref-resolution + cvss tests green; contract edges flow through the R2.1 bridge for the new ecosystems |

---

## 7. Severity-ranked findings and limitations

| ID | Severity | Summary | Exact source |
|---|---|---|---|
| F-R5-1 | **High** | PLUGIN section KeyError crash → EXTRACTION_ERROR with wrong engine attribution | `rubygems.py` header branch (`_SECTIONS` includes PLUGIN; provenance dict does not) |
| F-R5-2 | Medium | child-side source provenance dropped on cross-section edges (GEM parent → GIT/PATH child) | `rubygems.py` edge qualifiers (parent-side only) |
| F-R5-3 | Medium | platform-variant exact constraints misclassify AMBIGUOUS via numeric-prefix approximation (real corpus: 60 platform lines; all 10 real AMBIGUOUS are platform families) | `versions.py` numeric prefix via `rubygems.py` resolution |
| F-R5-4 | Info | `BUNDLED WITH` version line counted as invalid record | `rubygems.py` walk tail |
| F-R5-5 | Info | nested-constraint nearest-parent heuristic (synthetic-only; real Bundler output is flat) | `rubygems.py` parent stack |
| L-1 | Medium (standing) | Gradle `(n)` marker defect — gradle.py:78 unchanged; F-1 registered | R2.2 review |
| L-2 | Medium (standing) | pnpm project-committed real-world benchmark NOT_ESTABLISHED | R2.3 review |
| L-3 | Medium (standing) | Go native graph evidence NOT_GENERATABLE (no CLI); graph tier fixture-based | R2.4 review |
| L-4 | Medium (standing) | Rust cargo metadata NOT_GENERATABLE; kind/target edge evidence needs metadata | R2.4 review |
| L-5 | Low (standing) | R2.4 Low findings F-R4-A/B/C — unchanged | R2.4 review |
| L-6 | Medium (new, standing) | .NET lock tiers fixture-validated only: 0 real packages.lock.json/project.assets.json in corpus (disclosed) | R2.5 survey |
| L-7 | Low (new, standing) | csproj declarations not registry-dispatchable (arbitrary names); membership-parser territory | `registry.py` exact-name dispatch |

None of the standing limitations were silently marked resolved.

---

## 8. Acceptance verdict and R2.6 readiness

**R2.5 accepted-quality; R2.6 ready for separate approval.** The
findings are bounded: F-R5-1 is a one-line provenance-dict fix plus a
regression test (red-first), F-R5-2/F-R5-3 are provenance/precision
refinements with clear remediation paths (child-side qualifiers from the
universe's section metadata; verbatim-exact matching for `=` constraints
before falling back to the numeric-prefix approximation), F-R5-4/5 are
cosmetic. None affects the regression posture, npm byte-stability, or
any established ecosystem; the railsgoat real-world validation stands
with the AMBIGUOUS platform-family behavior correctly disclosed.

Suggested next-phase candidates: the F-R5-1..3 remediation batch (F-R5-1
red-first), the Gradle `(n)` red-first remediation (GAP-R2-08 closure),
or the remaining coverage-matrix ecosystems.

---

### Summary (≤10 bullets)

- Integrity: `f4e7dca` + `fa27704` verified on `952ab20`; inventories exact; R1 tag/R2.1–R2.4 preserved; registry.py the only modified existing file.
- **F-R5-1 (High):** a Gemfile.lock with a PLUGIN section crashes the extractor (KeyError) — probed at HEAD; degrades to a mis-attributed EXTRACTION_ERROR envelope.
- Ruby real-world validation stands: railsgoat 246 edges (232 VERIFIED / 10 AMBIGUOUS / 4 UNRESOLVED) with exact oracle agreement, reproduced in this review.
- **F-R5-2 (Medium):** child-side GIT/PATH provenance dropped on cross-section edges (parent-side correct).
- **F-R5-3 (Medium):** platform-variant exact constraints misclassify AMBIGUOUS via the numeric-prefix approximation — all 10 real AMBIGUOUS edges are platform families (defensible for ranges, wrong for exact platform constraints).
- .NET: CPM overrides resolve post-override ✓, multi-version ✓, TFM separation ✓, project refs skipped on both sides ✓, runtime assets counted ✓ — lock tiers fixture-validated and honestly disclosed (0 real lockfiles in corpus).
- Oracles independent (Ruby zero-overlap; NuGet shares only stdlib `ET`); 7/7 real-corpus reproductions PASS in this review.
- Regression reproduced: 5,002/27/67, identities 27/27 identical to baseline; npm byte-stability unchanged; FND-03 + CycloneDX green; Ruby deterministic on real evidence.
- Standing limitations preserved verbatim (Gradle `(n)`, pnpm/Go/Rust evidence tiers, R2.4 Low findings); two new disclosed (.NET lock fixture-only, csproj dispatch).
- **Verdict: ACCEPTED-QUALITY — R2.6 READY FOR APPROVAL.** F-R5-1 needs a bounded red-first fix before production scans of PLUGIN-bearing locks; F-R5-2/3 batchable. Stopping; awaiting explicit approval.

Report: `audit_output/R2_5_FINAL_REVIEW.md`. Stopping — strictly read-only, awaiting approval.
