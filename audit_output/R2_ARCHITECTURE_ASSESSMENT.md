# R2_ARCHITECTURE_ASSESSMENT.md
## R2.0 — Architecture Assessment · 2026-11-12

**Worktree:** `D:\data\Code test\R-SecOpsX_P0_AUDIT`
**Branch:** `integration/dependency-evidence-r1` @ `c350b07` (tag `r1-validated-20261112`)
**Mode:** planning only — no source, test, or branch changes; no merge/push.
Every claim below verified against the working tree or real corpus samples.

---

## 1. Verified repository state

Branch `integration/dependency-evidence-r1`, HEAD `c350b0711c277bf4a08f81c3081234d13f48cbae`,
tag `r1-validated-20261112` present. Pre-existing dirty/untracked files
preserved. All six implementation commits in ancestry (verified in Task 6,
Phase A).

## 2. What exists today (verified)

### The npm graph engine — `analysis/npm_lock_graph_v2.py` (ENGINE_VERSION NPM_LOCK_GRAPH_V2.2)

Public surface: `extract_verified_edges(lockfile_path) -> dict` with keys
`engine, source, lockfile_version, graph_status, verified_edge_count,
edges, …` where each edge carries `parent/child` (purl-shaped ids),
`parent_lockfile_path/child_lockfile_path`, `source`, `relationship`,
`dependency_kind`, `requested_spec`, `resolution_status`, `confidence: VERIFIED`,
`fingerprint` (sha256 over `parent|child`). Root node `pkg:npm/__root__`;
workspace/file ids `pkg:npm-workspace/…`, `pkg:npm-file/…`. Gates v2/v3 only
(`npm_lock_graph_v2.py:322-345`).

### The verified-edge join — `scanner/dependency_intelligence.py`

`join_verified_edges(sbom, edges)` filters `confidence == "VERIFIED"`, gates
ecosystems through `_is_npm_ecosystem()` (`:363`), matches on the
purl-equivalent triple (ecosystem-normalized + name + exact version, `_parse_edge_node`
`:342`), and stamps the four populations (definitive parent / F-1
`ambiguous_multiple_versions` / `ambiguous_multiple_parents` /
`verified_root_declared`) plus `verified_transitive`, per-instance
fingerprints (`:404-457`). `stamp_parent_provenance` (R1 W2) reads only the
join's stamps. **The join is ecosystem-agnostic in its matching mechanics —
only its gate and edge-id parsing are npm-specific.** This is the extension
point for R2, not a fork.

### Membership parsers — `scanner/manifests/*` (12 modules, 14 formats)

All are membership producers (Task 2's `LOCKFILES` set). Relevant internals
verified: `poetry_lock.py` also hosts `parse_pipfile_lock` (group
classification, no inter-package deps); `cargo_lock.py` docstring confirms it
already walks `[[package]]` name/version/dependencies; `nuget_packages.py`
already walks `dependencies.<tfm>` with Direct/Transitive types; `pnpm_lock.py`
uses PyYAML. **Several membership parsers already parse the very structures
R2 needs for edges — the extractors reuse that parsing knowledge without
modifying the parsers' contracts.**

### Integration path — `main.py`

One dependency-graph block (`main.py:3521-3600`): discovers lockfiles via the
one-walk index (`file_index.index_for(target).files(names={...})`), runs the
engine per file, collects `graph_results`, merges `verified_edges`, attaches
`payload["dependency_graph"]`, then the join (3918+) and provenance stamp
(R1 W2). **Adding ecosystems = extending the `names` set + a dispatch
registry; the collection/merge/join/provenance flow is already generic.**

### R1 consumer chain (untouched by R2)

CycloneDX exporter resolves endpoints generically via bom-ref/purl-equivalent
index (`_resolve_edge_endpoint`); Gemfile DEPENDENCIES classification (W3);
provenance (W2); `value_state` vocabulary. Cross-format consistency checks
from Task 6 (`audit_output/staging/crossformat_check.py`) and the NodeGoat
oracle (`oracle_nodegoat.py`) become standing regression instruments.

## 3. Architecture verdict

| Layer | Health | R2 action |
|---|---|---|
| Engine (npm) | sound, oracle-verified | **untouched** (per §5; no demonstrated defect) |
| Edge schema | npm-shaped; no ecosystem/scope fields | extend additively in a common contract |
| Join | mechanics ecosystem-agnostic | extend gate + identity normalization per ecosystem |
| Dispatch | single-lockfile hardcoded | registry + discovery set extension |
| Parsers | membership-only, sound | reused as parsing reference; extractors are NEW modules |
| Provenance/reporting | R1-complete | consumed as-is |
| Validation instruments | oracle + cross-format checkers | generalized per ecosystem |

**No architectural defect blocks R2. The gap is one of coverage and contract
formalization, which is exactly R2.0's scope.**

## 4. Evidence-reality finding (the load-bearing R2.0 result)

Sampling real lockfiles in the workspace proves the ecosystems split into
four evidence tiers (details and citations in the coverage matrix):

1. **Exact-resolved** (child pinned verbatim in the parent's record):
   pnpm snapshots, NuGet `packages.lock.json`.
2. **Constraint-resolvable** (parent declares name+constraint; lockfile also
   holds the resolved universe to disambiguate): Poetry, uv (`requires-dist`),
   Yarn v1/Berry, Cargo, Ruby (constraint lines).
3. **Resolved-evidence-required** (lockfile/manifest alone cannot yield the
   graph): Maven/Gradle (need `dependency:tree` / `gradle dependencies`
   artifacts), Go full graph (needs `go mod graph` output; go.mod alone gives
   direct declarations + indirect membership).
4. **Membership-only** (no inter-package relationships encoded at all):
   Pipfile.lock — graph extraction is **impossible from this format**; it will
   be reported as UNSUPPORTED with disclosure, never guessed.

This tiering is what §7's "report the limitation instead of guessing"
translates into in practice.

## 5. Proposed architecture (R2.1+ target shape)

```
analysis/lock_graph/
    contract.py        # edge schema, Confidence enum, fingerprint, tolerant build
    registry.py        # filename -> extractor dispatch (replaces hardcoded set)
    npm.py             # thin adapter delegating to npm_lock_graph_v2 (engine untouched)
    poetry.py uv.py pipfile.py yarn.py pnpm.py maven.py gradle.py gomod.py cargo.py gemfile.py nuget.py
```

- Each module exposes `extract(lockfile_path) -> contract-compatible dict`
  (same top-level shape as the npm engine output, so `main.py`'s
  `graph_results` merge is unchanged).
- `contract.py` builds edges with the §6 field set and confidence vocabulary;
  npm edges pass through a compatibility adapter that maps existing fields
  into the common schema **at the adapter layer only** — the npm engine's
  output format is not modified.
- Join extension: `_is_npm_ecosystem` gate → per-edge `ecosystem` field +
  per-ecosystem name normalization inside the existing purl-equivalent
  matcher (PyPI: PEP 503 `[-_.]+ → -` casefold; Maven: `group:artifact`;
  Go: module path casefold; others: exact/casefold as today).
- Discovery: extend `main.py`'s `names={...}` set from the registry; multiple
  lockfiles per ecosystem merge as today (NodeGoat's duplicated-lockfile case
  already handled by set-dedup).
- Root handling stays npm-specific: no synthetic root is minted for other
  ecosystems (their lockfiles have no root node concept); direct-declaration
  evidence continues to govern Direct classification per Task 2 rules.

## 6. Risks to the existing architecture (assessed)

1. Join identity normalization per ecosystem could mis-match if a normalizer
   is wrong — mitigated by per-ecosystem golden fixtures + the standing
   NodeGoat suite (npm path must remain byte-stable).
2. Extending `main.py` discovery adds scan cost for new lockfile types —
   bounded by filenames-only matching (no new walks).
3. CycloneDX endpoint resolution is generic but workspace/file prefixes are
   npm-specific — Yarn/pnpm workspace ids need contract-level handling
   (resolve to workspace member identity or drop-and-count, per W1 doctrine).
4. Ambiguity semantics differ per ecosystem (constraints may be satisfied by
   several entries) — the contract carries `verified_parent_instances`
   unchanged, so F-1 semantics apply per-ecosystem from day one.
