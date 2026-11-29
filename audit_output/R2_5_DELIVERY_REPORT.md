# R2_5_DELIVERY_REPORT.md
## R2.5 — Ruby/Bundler and .NET/NuGet Verified Dependency Graph Extraction · 2026-11-14

**Scope:** user-approved R2.5 (R2.5a Ruby/Bundler, R2.5b .NET/NuGet).
Branch `feature/r2-multiecosystem-graph`, HEAD `fa27704` (R2.5b). No
merges, no pushes, no history rewrites; R1 tag + R2.1–R2.4 commits
verified intact; pre-existing dirty state preserved; established
extractors byte-untouched (registry.py is the only modified existing
file: +27 dispatch lines).

---

## 1. Pre-implementation inspection (mandated)

- **R1/W3 (GAP-09) Gemfile direct-stamp fix is in place** and was NOT
  duplicated: `scanner/manifests/gemfile_lock.py` stamps membership
  `direct` from the DEPENDENCIES section (the indentation heuristic that
  stamped all 197 railsgoat specs direct was removed in R1). R2.5a adds
  the VERIFIED EDGE tier from the specs blocks — a separate concern that
  leaves the R1 classification untouched.
- **NuGet membership parser** (`nuget_packages.py`) covers
  csproj/Directory.Packages.props/packages.lock.json resolved versions —
  unchanged. R2.5b adds the relationship tiers the membership parser
  deliberately lacks.

## 2. Architecture decisions

- **Reuse, no fork:** both extractors emit the R2 contract envelope,
  purls via `scanner.purl` (which already maps `rubygems`→`gem` and
  `nuget`→`nuget`), joining through the ecosystem-scoped join (alias
  tables pre-contained `rubygems`/`gem` and `nuget`/`.net`). Zero
  join/contract changes. Edge ecosystem labels match membership rows
  exactly (`rubygems`, `nuget`).
- **Evidence tiers, honestly separated:**
  - Ruby: Gemfile.lock `specs:` blocks (GEM/GIT/PATH sections) = the
    resolved universe WITH parent-child declarations — constraint-
    resolvable tier (VERIFIED unique / AMBIGUOUS candidates / UNRESOLVED
    none), section provenance on edges (registry remote / git
    remote+revision / path). DEPENDENCIES tallied (direct + git `!`
    marks), NEVER edges. PLATFORMS counted. Gemfile declarations tallied
    per source kind + group blocks, NEVER edges.
  - .NET: packages.lock.json / project.assets.json `targets` = the
    resolved restore state — exact `Package/Version` child identities →
    VERIFIED on universe membership (AMBIGUOUS structurally absent, like
    pnpm); TFM qualifiers; contentHash provenance; runtime assets counted
    (files, not relations); project-type entries and project-referenced
    children skipped; restore types tallied per engine shape, never
    edges. packages.config = membership only, NEVER edges.
    Directory.Packages.props = CPM catalog tallied (Include/Update),
    NEVER edges; csproj arbitrary-named → not registry-dispatchable,
    remains membership-parser territory (disclosed).
- **Ruby dialect mapped locally** (versions.py untouched): pessimistic
  `~>` bumps the SECOND-TO-LAST segment — 2-segment major>0 → caret,
  2-segment major 0 → explicit conjunction, ≥3-segment → explicit lo/hi
  conjunction (handles the real corpus's 4-segment `~> 3.17.0.2`);
  comma conjunctions transform clause-by-clause; numeric-head prerelease
  constraints (`>= 5.a`) ride the contract's disclosed approximation.

## 3. Commits and changed files

| Commit | Files |
|---|---|
| `f4e7dca` (R2.5a) | `analysis/lock_graph/rubygems.py` (new), `tests/test_lock_graph_rubygems.py` (new, 21 tests), `tools/oracle_rubygems.py` (new), registry.py, pin test |
| `fa27704` (R2.5b) | `analysis/lock_graph/nuget.py` (new), `tests/test_lock_graph_nuget.py` (new, 16 tests), `tools/oracle_nuget.py` (new), registry.py, pin test |

Parent chain: `952ab20` (R2.4b) → `f4e7dca` → `fa27704` (HEAD). Both
oracles have zero shared symbols with their extractors (verified).

## 4. Test inventory (37 new tests)

- **Ruby (21):** chains, multiple parents, multiple versions, platform
  variants (`1.14.0-x86_64-linux` verbatim identity), git/path/registry
  provenance, pessimistic operator (3 forms incl. zero-major and
  4-segment), multi-clause conjunctions, AMBIGUOUS candidates, UNRESOLVED
  missing/no-match, duplicates, malformed counting, non-lockfile
  envelope, DEPENDENCIES tallies, Gemfile tallies, dispatch,
  determinism, vocabulary.
- **.NET (16):** lock chains, multiple parents, multiple TFMs, runtime
  assets counted-not-edged, restore-type tallies, project-ref skipping,
  unresolved, duplicate semantics, no-targets/garbage envelopes,
  assets edges with constraint verbatim + TFM qualifier, packages.config
  membership, CPM props tallies, dispatch, determinism, vocabulary.

## 5. Independent oracle results (real corpus)

**Ruby — 4/4 real files PASS** (`audit_output/logs/r25/`):

| Evidence | Result |
|---|---|
| railsgoat-main Gemfile.lock (real, 737 lines, 167 gems) | **246 edges: 232 VERIFIED / 10 AMBIGUOUS / 4 UNRESOLVED — oracle agreement exact on every identity and tally** |
| corpus vulnerable + vulnerable_rails_stack locks | PASS (2 VERIFIED / membership 3 each) |
| railsgoat Gemfile envelope | PASS (38 declarations) |

**.NET — 3/3 real files PASS:**

| Evidence | Result |
|---|---|
| CVE_Test packages.config | PASS (2 packages, membership envelope) |
| autogen dotnet Directory.Packages.props | PASS (112 CPM PackageVersions) |
| semantic-kernel dotnet Directory.Packages.props | PASS (**200 CPM PackageVersions**) |

Evidence-tier disclosure: **0 packages.lock.json / project.assets.json
files exist in the corpus** (survey-verified) — the .NET lock tiers are
fixture-validated and disclosed; the Ruby specs tier is real-world
validated (railsgoat is genuine Bundler output).

## 6. Regression gates

| Gate | Result |
|---|---|
| npm byte-stability | double-run sha256 `682e6cae…` — unchanged since R2.3 |
| Targeted suites (12 ecosystems + join/CDX/FND-03) | 237 passed |
| Full regression | **5,002 passed / 27 failed / 67 skipped** (23:10) |
| Failure identities vs baseline | **27/27 identical, 0 new, 0 gone** |
| Test-count reconciliation | 4,965 + 21 + 16 = **5,002 — exact** |
| Clean-checkout reproduction | temp worktree at `fa27704`: 145/145 targeted tests |
| Established behavior | registry.py is the only modified existing file (+27 dispatch lines); all extractors/tests/oracles for npm/Yarn/pnpm/Poetry/uv/Maven/Gradle/Go/Cargo unchanged |

## 7. Outstanding limitations (kept registered, NOT silently resolved)

1. **Gradle `(n)` marker defect** (R2.2 F-1) — still registered,
   `gradle.py:78` unchanged; red-first remediation remains the GAP-R2-08
   closure prerequisite.
2. **pnpm project-committed real-world benchmark: NOT_ESTABLISHED** —
   unchanged (tool-generated import artifact only).
3. **Go native graph evidence: NOT_GENERATABLE** (no CLI) — unchanged;
   graph tier fixture-based.
4. **Rust cargo metadata: NOT_GENERATABLE** — unchanged.
5. **R2.4 low findings** (F-R4-A/B/C) — still open, unchanged.
6. **NEW — .NET lock tiers: NO real-world lockfile evidence** — zero
   packages.lock.json / project.assets.json in the corpus; fixture-
   validated and disclosed. Real .NET evidence = packages.config + CPM
   props envelopes (validated above). A committed lockfile from any real
   .NET build would close this.
7. **NEW — csproj declarations not registry-dispatchable**: arbitrary
   filenames can't match the exact-name registry; csproj declarations
   remain membership-parser territory (disclosed in the envelope).

## 8. R2.6 readiness recommendation

R2.5 delivered complete: both ecosystems implement the approved evidence
tiers, 37 new tests pass, both independent oracles agree exactly on all
real corpus evidence, the full-regression failure set is byte-identical
to the 27-baseline, and nothing established was modified beyond the
registry dispatch. **R2.6 may be approved separately.** Remaining R2.0
roadmap candidates: Gradle `(n)` red-first remediation (GAP-R2-08), the
F-R4-A/B/C hygiene batch, and the remaining membership-only ecosystems
(Composer, NuGet projects.config upgrade path, etc. per the coverage
matrix).

Stopping here — R2.5 complete only. Awaiting separate approval for R2.6.
