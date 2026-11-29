# TASK5_ARCHITECTURE_REVIEW.md
## Architecture and Contract Review — Dependency Evidence Integrity

**Audit worktree:** `D:\data\Code test\R-SecOpsX_P0_AUDIT` · **Date:** 2026-11-11
**Branch reviewed:** `fix/f123-remediation` @ `dcc5146`

---

## A. Dependency Classification

### Current contract

Four distinct populations, one classification rule:

| Population | Producer | Where it may appear |
|---|---|---|
| **Direct** | `direct=True` from manifest parsers (package.json:673, requirements:1145, pom/csproj/pyproject) + cross-fill (`sbom.py:1440-1448`) | Canonical SBOM only |
| **Transitive** | Evidence gate: named parent, real path head, lockfile membership, or `verified_transitive` (join-only stamp) | Canonical SBOM only |
| **Unknown** | Gate outcome when no evidence exists (flag-only rows, unresolvable identities) | Canonical SBOM only |
| **Heuristic candidates** | `_collect_transitive_candidates()` from TRANSITIVE_DEPS table | **Disclosed section only** (`payload["heuristic_dependency_candidates"]`) — never canonical |

### Verified invariants

1. **Single rule, two readers.** `infer_dependency_type()` is the only classifier;
   `_stamp_report_fields()` (finalize) and the enrich layer both call it — they
   cannot disagree (`scanner/sbom.py:1591-1598`, `dependency_intelligence.py:115`).
2. **Quarantine holds.** Candidates carry `transitive_guess=True` +
   `heuristic_source/parent/reason` and **no `dependency_type` claim**; zero-leak
   audit across payload/CycloneDX/SPDX/reachability on both benchmarks
   (`audit evidence: data/outputs/review_nodegoat_after_f3`, `task3_juiceshop`).
3. **No re-entry path.** The only consumer of candidates is the disclosure
   section; no summary, count, or enrichment reads them. Ingest path
   (`add_transitive=False`) discloses an empty section.

### Consistency across the pipeline — findings

- **Consistent:** parse → finalize stamp → package-intelligence enrich →
  dep-intelligence enrich → summaries all resolve through one gate.
- **Residual nuance (P3, tally semantics):** join `unmatched` mixes direct rows
  without index hits into the same tally as non-direct edge-less rows
  (NodeGoat: `unmatched`=28 = 10 edge-less non-direct + 18 direct-without-hits).
  Stamp correctness unaffected; tally could split `direct_unmatched` for clarity.
- **Residual nuance (P3):** TRANSITIVE_DEPS is a static 4-entry table — candidate
  coverage is tiny by design. Fine as an honesty mechanism; do not grow it into a
  second classifier.

**Verdict: classification semantics are consistent pipeline-wide. The
Direct/Transitive/Unknown/Heuristic distinction is preserved end-to-end.**

---

## B. Canonical Package Identity

### Current implementation

- `scanner/purl.py` — the single PURL authority: `purl(name, version, ecosystem)`,
  `None` for placeholders/ranges/URLs/VCS/missing coordinates; npm scopes
  percent-encoded; Maven requires `group:artifact`; deterministic offline.
- `normalize_ecosystem()` (`package_intelligence.py:355`) — canonical ecosystem
  aliases (npm/node/javascript→npm, pypi/python/pip→pypi, maven/java→maven, …).
- Join identity: **purl-equivalent triple** (npm-normalized ecosystem +
  case-insensitive name + exact version), compared component-wise
  (`_parse_edge_node`) so percent-encoded scopes match raw engine purls.

### Gap assessment (per review scope)

| Area | State | Evidence |
|---|---|---|
| Ecosystem normalization | **Adequate** — one normalizer; join inlines an npm-only alias set to stay import-light (documented duplication, same vocabulary) | `dependency_intelligence.py:288-292` |
| Package name normalization | **Minimal by design** — case-insensitive only for npm join; `_normalise()` (strip `-_./`) exists for the typosquat/vuln tables, deliberately NOT used for identity (would conflate distinct packages) | `sbom.py:_normalise` |
| Version matching | **Exact-string** in the join; correct for lockfile-resolved identities; manifest ranges (version `unknown`) are skipped and counted, never fuzzy-matched | `dependency_intelligence.py:337-341` |
| Scoped npm packages | **Handled** — `rpartition("@")` parse + component-wise compare defeats the `%40` encoding mismatch | `test_join_scoped_package_identity` |
| Duplicate versions | **Handled** — (name, version) keys distinguish nested/hoisted instances; NodeGoat multi-version rows each match their own edges | probe run 1 (`cookie@0.4.2` vs `cookie@0.5.0`) |
| Duplicate identities | **Prevented in scan mode** — dedupe on (name, version, ecosystem); 1,091 rows / 0 duplicate keys on NodeGoat. Ingest mode can carry duplicates → both stamped (documented, acceptable: same component) | `sbom.py:1411-1418` |
| Missing/unresolved versions | **Honest** — skipped + counted (`skipped_incomplete_identity`), never guessed; purl `None` | join summary; `purl.py` |
| Cross-format identity consistency | **Gap (P2):** CycloneDX `dependencies[]` refs are raw engine purls (`pkg:npm/@scope/name@v`) while component `bom-ref`s derive from `scanner.purl` (percent-encoded `%40`). For scoped packages a `dependsOn` entry may not resolve to a component ref. Non-scoped trees are unaffected. | `cyclonedx_export.py:503-530` vs `_bom_ref/_purl` |

### Verdict

**One PURL normalization system exists — do not build a second.** The only real
identity gap is the CycloneDX ref-vs-dependsOn encoding mismatch (roadmap P3-1,
fix inside the existing exporter, not a new system).

---

## C. Verified Dependency Relationships

### Contract as implemented (`join_verified_edges`, `analysis/npm_lock_graph_v2`)

1. **Extraction:** VERIFIED only from explicit `dependencies` declarations in
   `package-lock.json` v2/v3; workspace/file/link/alias kinds resolved distinctly;
   fingerprints = sha256(parent|child); root = synthetic `pkg:npm/__root__`.
2. **Matching:** confidence==VERIFIED filter; versionless/malformed node ids
   counted, never matched.
3. **Population outcomes** (all disclosed via `payload["verified_edge_join"]`):
   single parent@single version → parent/introduced_by/dependency_path +
   instance-exact fingerprint (F-2); one name@several versions →
   `ambiguous_multiple_versions` + full instance list, **no parent path** (F-1);
   several names → `ambiguous_multiple_parents` + instance pairs; root-only →
   `verified_root_declared`, no parent fields; direct rows keep manifest
   introduction.
4. **F-3:** resolution walk is platform-independent "/" arithmetic; NodeGoat
   wrong-resolution 350/1,907 (18.35%) → **0/1,928**.

### Required invariant — verified parent ≠ fully verified root-to-package path

**Holds.** Three structural guarantees:
- Root declarations produce `verified_root_declared` only — the synthetic root is
  never written into `parent`/`dependency_path`.
- Parent stamps are **single-hop** (`[parent@version, child@version]`); no
  transitive path reconstruction is attempted anywhere.
- Ambiguous cases mint no path at all — only the instance list.

A "verified root-to-package path" claim would require chaining hops across
ambiguous instances; no code does this, and the spec §C requirement is satisfied
by construction. Recommend pinning it with one negative test in the next test
touch (roadmap P5): assert no record ever carries a `dependency_path` longer than
2 or containing `__root__`.

### Residual limitations (disclosed, by design)

- Engine edges only from explicit `dependencies` — dev/optional/peer not edged.
- npm-only join; other ecosystems wait for extractors (roadmap P2).
- Join `unmatched` tally mixes direct rows (noted in §A; P3).

---

## D. SBOM and Report Consistency

### Populations per artifact (measured, NodeGoat after-F3 + juice-shop)

| Artifact | Canonical components | Heuristic candidates | Exporter extras | Consistency |
|---|---|---|---|---|
| `clean_report.json` SBOM | 1,091 / 166 | separate `heuristic_dependency_candidates` (0 / 2) | — | reference |
| Excel SBOM sheet | 1,091 / 166 rows | not rendered | Legend/provenance note rows | ✓ |
| CycloneDX | 1,091 / 166 distinct identities (NodeGoat split 804 `library` + 287 `application` — exporter type assignment, pre-existing) | absent | app/data entries; `dependencies[]` from VERIFIED edges only (564) | ✓ identities; ⚠ scoped ref mismatch (§B) |
| SPDX | 1,091 / 166 (`dependency_type` in package comments; no relationships section) | absent | — | ✓ (no relationship channel — gap P3-3) |
| PDF | renders Type D/T letters; no Parent column (by design); counts from `len(sbom)` | absent | — | ✓ |
| HTML triage | embeds `triage_subset()` (aggregates/findings) by design; not full SBOM | absent | — | ✓ |
| Summaries | `dependency_summary` == `sbom_summary` (same gate) | excluded | — | ✓ |
| Reachability | computed over canonical SBOM only | excluded | — | ✓ |

### Findings

1. **Consistent everywhere measurable.** Counts agree across all five formats on
   both benchmarks; quality-score component_count matches.
2. **Exporter-specific extras are disclosed by construction** (CycloneDX
   app/data entries; SPDX document annotations). The one interoperability defect
   is the scoped-ref mismatch (§B → gap P3-1).
3. **SPDX has no relationship channel** — verified edges exist in the payload but
   SPDX output carries none (SPDX 2.3 `relationships` would be the home).
   Roadmap P3-3.
4. **Ambiguity disclosures are payload-only today** — `verified_parent_instances`
   and `parent_resolution` do not surface in Excel/PDF (Parent column shows the
   parent when definitive, `--` otherwise — honest but silent about *why*).
   Roadmap P3-4: render a marker (e.g. `ambiguous (3 verified parents)`).

---

## E. Lockfile Coverage

### Parsing vs graph extraction — the load-bearing distinction

| Ecosystem | Parser (membership) | Graph extractor (parentage) | Notes |
|---|---|---|---|
| npm | ✓ package-lock.json (+ yarn/pnpm/bun/deno membership rows) | ✓ **v2/v3 only** | `lockfileVersion not in (2,3)` → unsupported; v1 also yields no rows from `_parse_package_lock` |
| Yarn | ✓ yarn.lock (rows `direct=False`, npm ecosystem) | ✗ | Membership evidence only |
| pnpm | ✓ pnpm-lock.yaml | ✗ | Membership only |
| Bun | ✓ bun.lock | ✗ | Membership only |
| Deno | ✓ deno.lock | ✗ | Membership only |
| Poetry | ✓ poetry.lock (`direct=False` post-Task-2) | ✗ | Membership only; cross-fill from pyproject |
| Pipfile | ✓ Pipfile.lock (`direct=False` post-Task-2) | ✗ | Membership only; no Pipfile manifest parser → all rows Transitive-without-parent |
| uv | ✓ uv.lock | ✗ | Membership only |
| Cargo | ✓ Cargo.lock | ✗ | Membership only |
| Maven | ✓ pom.xml (+ managed versions) | ✗ | Manifest = direct list, not a resolved tree |
| Go | ✓ go.mod (direct) + go.sum (membership) | ✗ | go.sum rows Transitive via LOCKFILES |
| Composer | ✓ composer.lock | ✗ | Membership only |
| Gemfile | ✓ Gemfile.lock (`direct: indent<=4` heuristic) | ✗ | Heuristic direct-stamp pre-dates the evidence gate; flag for roadmap review |
| NuGet | ✓ packages.lock.json | ✗ | Membership only |

**Rule honored:** graph support is claimed only where `extract_verified_edges()`
runs. Membership classification (`LOCKFILES` → Transitive, parent unnamed) is
never presented as parentage.

### Coverage verdict

Graph extraction = **1 of 14 ecosystems (npm v2/v3)**, with dev/optional/peer
declarations un-edged even there. This is the largest remaining
dependency-functionality gap and anchors roadmap Phase 2.

---

## Summary of design health

| Area | Health | One-line |
|---|---|---|
| A. Classification | **Sound** | One gate, four populations, quarantine holds |
| B. Identity | **Sound, one interop defect** | Single PURL authority; CycloneDX scoped-ref mismatch |
| C. Relationships | **Sound** | Verified ≠ root-to-package invariant holds by construction |
| D. Report consistency | **Sound, two gaps** | Counts agree everywhere; SPDX relationships + ambiguity surfacing missing |
| E. Coverage | **The gap** | npm-only graph extraction; 13 ecosystems membership-only |