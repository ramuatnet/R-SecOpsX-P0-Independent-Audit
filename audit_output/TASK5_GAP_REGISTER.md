# TASK5_GAP_REGISTER.md
## Prioritized Gap Register — Dependency Evidence Integrity

**Audit worktree:** `D:\data\Code test\R-SecOpsX_P0_AUDIT` · **Date:** 2026-11-11
**Branch reviewed:** `fix/f123-remediation` @ `dcc5146`
**Priority key:** P0 = incorrect security conclusions / evidence integrity ·
P1 = missing core dependency-graph functionality · P2 = interoperability,
reporting, ecosystem coverage · P3 = optimization and enhancements

Only *remaining* work is registered — completed functionality (classification
gate, quarantine, npm join, F-1/F-2/F-3, parity, count honesty) is intentionally
absent.

| ID | Gap | Impact | Severity | Dependencies | Recommended phase |
|---|---|---|---|---|---|
| GAP-01 | **Graph extraction exists for npm only** (13 ecosystems membership-only: Yarn, pnpm, Bun, Deno, Poetry, Pipfile, uv, Cargo, Composer, Gemfile, NuGet, Go, Maven) | Parent/introduced_by/dependency_path stay empty for most estates; transitive classifications rest on membership evidence alone — honest but evidence-poor | **P1** | None (each extractor independent; yarn/pnpm share npm identity rules) | Roadmap Phase 2 |
| GAP-02 | **Non-npm verified-edge join absent** — `join_verified_edges()` filters to npm ecosystems by design | Once GAP-01 extractors land, their edges cannot reach SBOM records without extending identity matching per ecosystem | **P1** | GAP-01 | Roadmap Phase 2 (with each extractor) |
| GAP-03 | **Reachability is static-table + name-only matching** (`reachability.py:map_references_to_sbom` matches source references by name, `reachability_source: STATIC_TABLE`) | Reachable-vulnerable conclusions can mis-attribute (name collisions, no version gate, no import graph); disclosed in PDF legend but is the weakest evidence class in the dependency chain | **P0-adjacent P1** | GAP-01 not required; independent import-graph work | Roadmap Phase 4 |
| GAP-04 | **CycloneDX scoped-ref mismatch** — `dependencies[]` refs are raw engine purls (`pkg:npm/@scope/name@v`) while component `bom-ref`s use `scanner.purl` percent-encoding (`%40`); scoped `dependsOn` entries may not resolve to components | Interoperability: downstream CycloneDX consumers (dependency-graph UIs, SBOM quality tools) can see dangling refs on scoped trees | **P2** | None | Roadmap Phase 3 (fix inside existing exporter) |
| GAP-05 | **SPDX carries no relationships** — verified edges exist in payload but SPDX output has no `relationships` section | SPDX consumers get an inventory without parentage; cross-format graph parity broken | **P2** | None (payload already has edges) | Roadmap Phase 3 |
| GAP-06 | **dev/optional/peer dependencies not edged** — engine reads only explicit `dependencies` maps | Root devDependencies yield no `verified_root_declared`; optional/peer parents invisible; disclosed in join summary text | **P2** | None | Roadmap Phase 2 |
| GAP-07 | **npm lockfile v1 unsupported** — engine gates to v2/v3; v1 locks also yield no rows from `_parse_package_lock` | Legacy estates produce no lockfile rows at all | **P2** | None | Roadmap Phase 2 (low) |
| GAP-08 | **Ambiguity disclosures not surfaced in rendered reports** — `parent_resolution` / `verified_parent_instances` are payload-only; Excel/PDF show `--` with no reason marker | Readers cannot distinguish "unknown parent" from "77 verified instances, ambiguous" | **P2** | None | Roadmap Phase 3 |
| GAP-09 | **Gemfile.lock direct-stamp is an indentation heuristic** (`direct: indent <= 4`, pre-dates the evidence gate) | Gemfile rows can carry evidence-inconsistent `direct` flags that the gate then trusts (direct=True → classification bypasses evidence) | **P2** | None | Roadmap Phase 2 (audit + fix with parser) |
| GAP-10 | **Full regression carries 27 pre-existing failures** (span-layer, dead-code, governance ledgers, fuzz, self-scan) — unrelated to dependency scope but they mask new regressions in those files | Failure-set must be diffed against baseline on every change; noisy signal | **P2** | None | Roadmap Phase 5 (baseline triage) |
| GAP-11 | **Join `unmatched` tally mixes populations** (direct rows without hits counted with non-direct edge-less rows; NodeGoat 28 = 18 direct + 10) | Tally consumers cannot tell "no evidence" from "direct, skip-by-design" | **P3** | None | Roadmap Phase 3 (tally split, additive) |
| GAP-12 | **TRANSITIVE_DEPS table is a static 4-entry knowledge base** — candidate coverage tiny; heuristic candidates disclose only flask/django/requests/express children | Honesty mechanism works but discloses almost nothing on real estates | **P3** | None | Roadmap Phase 4 (optional: grow table or retire) |
| GAP-13 | **Task-package documentation drift** — ztask5.md cites Task 4 as `f3b2e8c` (nonexistent; actual `dcc5146`); no PROGRESS.md exists | Future reconciliations cannot trust the task package's own pointers | **P3** | None | Immediate documentation fix (no code) |
| GAP-14 | **Per-field provenance incomplete** — `field_provenance` covers version/license only; purl, cvss, dependency_type, parent lack per-field reasons | Provenance consumers cannot ask "why does this row have this purl?" | **P3** | None | Roadmap Phase 1 (extends existing ladder) |
| GAP-15 | **Windows/POSIX CI matrix absent** — F-3 was a Windows-only defect caught only by manual review; no platform matrix guards the defect class | Platform-specific resolution bugs can regress silently on single-platform runs | **P2** | CI infrastructure (opencodetask D-4) | Roadmap Phase 5 |

### Severity rationale

- **No P0 items are open.** The review's three defects (F-1/F-2/F-3) — the only
  candidates for "incorrect security conclusions" — are remediated and
  oracle-verified. GAP-03 is the closest to P0 (reachability can overstate
  exploitability) and is scheduled first in Phase 4; until an import graph
  exists, the static table is disclosed as static, which keeps it honest.
- **P1 = GAP-01/02/03:** the dependency graph's core promise (verified
  parentage) covers one ecosystem, and reachability — the security conclusion
  layer — rests on the weakest evidence.
- **P2 = reporting/coverage:** the graph is correct where it exists; consumers
  and ecosystems are the gap.
- **P3 = hygiene:** tallies, tables, docs, provenance depth.