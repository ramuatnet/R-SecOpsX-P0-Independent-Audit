# TASK5_ROADMAP.md
## Proposed Implementation Roadmap — Dependency Evidence Integrity

**Audit worktree:** `D:\data\Code test\R-SecOpsX_P0_AUDIT` · **Date:** 2026-11-11
**Branch baseline:** `fix/f123-remediation` @ `dcc5146`
**Status:** PROPOSAL ONLY — no implementation authorized by this task.

Ordering principle: identity first (everything joins on it), then extractors
(more evidence), then interoperability (more consumers), then intelligence
(better conclusions), then evaluation (prove it). Each phase gates the next.

---

## Phase R1 — Dependency identity and PURL completion

**Objective:** one identity system, provenance on every populated field, and the
CycloneDX scoped-ref defect closed.

**Scope**
- GAP-04: normalize `dependencies[]` refs in `reporting/cyclonedx_export.py` to
  the same percent-encoded form `scanner.purl` emits (or resolve via component
  bom-ref lookup) — exporter-local fix, no new normalization system.
- GAP-14: extend `field_provenance` ladder (currently version/license) to purl,
  cvss, dependency_type, parent in `scanner/sbom.py` producers.
- Gemfile.lock audit (GAP-09): verify `direct: indent <= 4` against real Gemfile
  trees; correct the stamp or wrap it in evidence.

**Files/modules:** `reporting/cyclonedx_export.py`, `scanner/sbom.py`
(`_stamp_report_fields`, provenance helpers), `scanner/manifests/gemfile_lock.py`,
`scanner/purl.py` (read-only reuse).

**Prerequisites:** none.

**Expected behavior:** every CycloneDX `dependsOn` ref resolves to a component in
the same document (scoped and unscoped); every populated SBOM field carries a
reason or an explicit "declared by parser" provenance.

**Positive tests:** scoped `dependsOn` resolves (round-trip test with
`@scope/pkg` fixture); provenance map present for all five fields on a
manifest-range record.
**Negative tests:** unresolvable purl still yields no ref; provenance absent for
genuinely absent fields (no invented reasons).
**Regression gates:** full CycloneDX round-trip suite (`test_cvss_cyclonedx`),
count-parity render (5 tests), existing 250 targeted tests.
**Benchmark acceptance:** NodeGoat + juice-shop re-scan; `dependencies[]` ref
resolution rate 100% (currently <100% on scoped trees).
**Risks/compat:** CycloneDX output shape unchanged (values only); Gemfile
re-stamp may shift some Ruby rows Direct↔Transitive — disclose in commit per
ground rule 7.

---

## Phase R2 — Lockfile graph extractor expansion

**Objective:** verified parentage beyond npm, one extractor contract.

**Scope**
- GAP-01: extractors for the highest-value formats in order: **Yarn** (v1 lock +
  Berry), **pnpm**, **Cargo**, **Poetry**, **Go** (module graph from go.mod
  require + go.sum pins), then Composer/Gemfile/Bun/Deno/NuGet.
- GAP-02: extend `join_verified_edges()` identity matching per ecosystem
  (PyPI name-normalization, Maven `group:artifact`, Go module paths) — extend the
  existing purl-equivalent triple; do NOT fork a second join.
- GAP-06: npm engine optionally edges `devDependencies`/`optionalDependencies`
  with `dependency_kind` disclosure (engine already classifies kinds).
- GAP-07: npm lockfile v1 support (legacy, last).
- GAP-09: Gemfile direct-stamp correction rides with its extractor work.

**Files/modules:** `analysis/npm_lock_graph_v2.py` (rename/parametrize to
`analysis/lock_graph/` per-engine modules recommended), `scanner/manifests/*`,
`scanner/dependency_intelligence.py` (join), `main.py` (extractor dispatch).

**Prerequisites:** R1 (identity provenance) so cross-ecosystem joins are
traceable from day one.

**Expected behavior:** each extractor emits the same edge schema
(`parent`/`child` purl-equivalent ids, `confidence: VERIFIED`, fingerprint,
source); the join stamps parentage for all ecosystems with the same
ambiguity/provenance contract; per-engine tallies disclosed in
`verified_edge_join`.

**Positive tests:** per-extractor golden lockfiles (multi-level, scoped, nested,
workspace/workspace-alias for yarn/pnpm, `[[package]]` variants) with
oracle-computed expected parents.
**Negative tests:** ambiguous parents stay disclosed; unresolvable specs
skipped-and-counted; corrupted lockfile → `EXTRACTION_ERROR` disclosed, scan
survives.
**Regression gates:** existing npm suite must remain green (npm extractor
untouched or wrapper-only); 250 targeted + parity render.
**Benchmark acceptance:** NodeGoat (npm) unchanged at 0 wrong-resolution; one new
benchmark per major extractor (e.g. a Cargo tree, a Yarn workspaces tree) with
oracle mismatch = 0.
**Risks/compat:** per-format topology semantics differ (workspaces, overrides,
patched deps) — each extractor ships its own documented deviations; join schema
additive only.

---

## Phase R3 — SBOM relationship and format interoperability

**Objective:** the verified graph reaches every consumer.

**Scope**
- GAP-05: SPDX 2.3 `relationships` (`DEPENDS_ON`, `DESCRIBES`) from the same
  verified edges in `reporting/spdx_export.py`.
- GAP-08: surface ambiguity in renderers — Excel Parent cell
  `ambiguous (N verified parents)`, PDF Type-legend note, `parent_resolution`
  column in the JSON-facing sheets; add `ambiguous_parent_versions` to the
  existing disclosure block.
- GAP-11: split join tally `unmatched` → `unmatched` (non-direct) +
  `direct_unmatched` (skip-by-design).
- Cross-format parity gate: same parentage counts in JSON, CycloneDX
  `dependencies`, SPDX `relationships`.

**Files/modules:** `reporting/spdx_export.py`, `reporting/excel_report.py`,
`reporting/pdf_report.py`, `reporting/triage_spa.py` (subset addition),
`scanner/dependency_intelligence.py` (tally split only).

**Prerequisites:** R1 (ref normalization), R2 (more edges make relationships
worth rendering).

**Expected behavior:** a reader of any artifact can answer "who introduces this
component, and is that verified or ambiguous?" without opening the JSON.

**Positive tests:** SPDX relationships count == verified-edge distinct-parent
count; Excel ambiguity marker on a fixture row; parity of parentage counts
across formats.
**Negative tests:** unverified edges never serialize into any format; ambiguous
rows never print a definitive parent.
**Regression gates:** count-parity render; CVSS exporter suites; 250 targeted.
**Benchmark acceptance:** NodeGoat + juice-shop re-render; parity counts equal
across all formats; zero bare-placeholder cells (existing Gate-3 rule).
**Risks/compat:** SPDX consumers vary — relationships are additive JSON keys;
Excel column additions shift column indices (readers patched in same commit per
ground rule 4).

---

## Phase R4 — Dependency reachability and vulnerability intelligence

**Objective:** replace the weakest evidence class with computed evidence.

**Scope**
- GAP-03: import/entry-graph reachability per `opencodetask.md` A-2 — per-project
  import table (stdlib `ast` for py, regex import table for js/ts/java/go),
  ecosystem-aware matching with version gates, classification
  `REACHABLE | POSSIBLY_REACHABLE | UNREACHABLE` with reason strings; annotate +
  demote confidence, never delete (overlay O-rule 5).
- Name-only `map_references_to_sbom` upgraded to (name, version-range,
  ecosystem) matching against canonical SBOM.
- GAP-12 (optional): grow or retire TRANSITIVE_DEPS once computed reachability
  exists — the honesty table may be redundant by then.

**Files/modules:** new `analysis/sca_reachability.py`, `scanner/reachability.py`
(matching core), `scanner/package_intelligence.py` (consume), renderer columns.

**Prerequisites:** R1 (identity), R2 (parentage enriches reasons).

**Expected behavior:** `reachability_source` graduates from `STATIC_TABLE` to a
computed source with per-finding reasons; reachable-vulnerable counts backed by
observed imports; static table retained as disclosed fallback.

**Positive tests:** fixture tree importing a vulnerable API → REACHABLE with
file:line reason; unused vulnerable dep → UNREACHABLE; version-gated match
rejects a different-version import.
**Negative tests:** zero reachable findings demoted; no fabricated reasons;
absent import graph (ingest mode) → disclosed skip.
**Regression gates:** existing reachability suites; full targeted set.
**Benchmark acceptance:** juice-shop + NodeGoat + one Python corpus (VAmPI):
≥30% of SCA findings demoted UNREACHABLE with triager-agreed reasons on a
20-row sample; zero false demotions.
**Risks/compat:** flag-gated (`RSECOPSX_SCA_REACHABILITY=1` per overlay rules);
reachability conclusions change report KPIs — before/after disclosed per ground
rule 2.

---

## Phase R5 — Benchmark corpus and accuracy evaluation

**Objective:** make dependency-graph correctness continuously measurable.

**Scope**
- GAP-10: triage the 27 pre-existing failures to restore a clean signal.
- GAP-15: Windows+POSIX CI matrix (rides on opencodetask D-4) — F-3's defect
  class gets a permanent guard.
- Lockfile oracle corpus: check in the independent npm-resolution oracle as a
  test fixture; add per-extractor oracles as R2 lands.
- NodeGoat + juice-shop + one multi-ecosystem tree as standing benchmark targets
  with committed evidence snapshots and before/after deltas in
  `docs/integrity_deltas.md` (ftasks ground rule 2).

**Files/modules:** `tests/` (oracle fixtures), CI workflows, `tools/baseline.py`
ecosystem extension.

**Prerequisites:** R2 for per-extractor oracles; CI bootstrap for the matrix.

**Expected behavior:** every extractor change triggers oracle replay; platform
matrix runs the Windows-sensitive suites; benchmark deltas recorded per change.

**Positive tests:** oracle replay green per extractor; matrix green on both OS.
**Negative tests:** corrupted lockfile corpus entries fail loudly; oracle drift
fails CI.
**Regression gates:** failure-set diff against the committed 27-failure baseline
until triaged to zero.
**Benchmark acceptance:** zero oracle mismatches across all extractors on all
corpus trees; wall-time budget respected (ftasks rule 9).
**Risks/compat:** corpus size vs CI time — shard (opencodetask D-4 xdist);
snapshots are data files, versioned, never fetched at scan time (O-rule 7).

---

## Cross-phase invariants (binding for every phase)

1. No heuristic candidate re-enters canonical SBOM (Task-3 contract).
2. One classification rule (`infer_dependency_type`); one PURL authority
   (`scanner/purl.py`); one join (`join_verified_edges`).
3. Verified parent ≠ root-to-package path; ambiguous cases mint no path.
4. Fingerprint provenance travels with the stamped instance; ordering cannot
   change output.
5. Red-first testing; failure-set diff against the committed baseline in every
   phase; benchmarks measured with controls per ftasks ground rules.

**Not authorized by this document:** any implementation. Each phase requires its
own approval with scope confirmed against this roadmap.