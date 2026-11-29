# R2_ROADMAP.md
## R2.0 — Phased Implementation Roadmap (PROPOSAL — no implementation authorized) · 2026-11-12

**Baseline:** `integration/dependency-evidence-r1` @ `c350b07` (tag `r1-validated-20261112`).
**Branch (created only after this roadmap is approved):** `feature/r2-multiecosystem-graph` off `c350b07`.
Cross-phase invariants from the R1 roadmap remain binding (single gate, single
PURL authority, single join, quarantine, verified ≠ root-to-package path,
red-first testing, failure-identity diffing, benchmark controls).

Each phase: its own commit, red-first tests, fixtures, independent oracle,
benchmark acceptance report, and failure-identity-clean regression. No phase
combines ecosystems.

---

## R2.1 — Python verified dependency graphs (Poetry, uv, Pipenv)

**Scope:** `analysis/lock_graph/{contract.py, registry.py, poetry.py, uv.py, pipfile.py}` +
npm adapter; join gate extension with PEP 503 normalization (GAP-R2-06);
main.py registry dispatch. Pipfile ships as UNSUPPORTED-with-disclosure
(GAP-R2-01) — membership/group classification only, never guessed edges.

**Evidence basis (verified):** Poetry `[package.dependencies]` + markers/extras;
uv `[package.metadata].requires-dist` + markers. Constraint resolution against
the lockfile's own `[[package]]` universe; multi-match → AMBIGUOUS (F-1
semantics), never arbitrary selection.

**Tests:** 18-scenario fixture suites per extractor; golden TOML fixtures;
red-first. **Oracle:** `oracle_poetry.py`, `oracle_uv.py` (fresh constraint
solver). **Benchmarks:** DVAP (poetry), flask (uv) — real corpus, oracle
0-incorrect/0-invented/0-missing; join + CycloneDX + provenance counts
disclosed. **Gates:** npm byte-stability (NodeGoat suites + artifact
equality), targeted 123, parity 5, full-regression identity diff.

## R2.2 — Java dependency graphs (Maven, Gradle)

**Scope:** `maven.py` (pom direct declarations + resolved-tree artifact
ingestion when present), `gradle.py` (lockfile membership + resolved evidence
when present). GAP-R2-02 disclosure discipline: no resolved artifact →
membership/direct only, `UNSUPPORTED` for unverifiable relationships.

**Evidence basis:** pom scopes/exclusions/classifiers preserved
(`group:artifact:classifier@version`); Gradle per-configuration locks flat —
parent map only from resolution output.

**Tests:** 18 scenarios incl. exclusions, classifiers, multi-module poms,
conflict resolution artifacts. **Oracle:** independent tree-artifact parsers.
**Benchmarks:** spring-petclinic / WebGoat / BenchmarkJava poms (direct +
membership acceptance; verified-edge acceptance only if resolution artifacts
are produced with the native tools — GAP-R2-08).

## R2.3 — JavaScript graph expansion (Yarn, pnpm) — npm regression guard

**Scope:** `yarn.py` (v1 + Berry gate, aliases, workspaces),
`pnpm.py` (v6+ snapshots exact-id edges, importers/peers). GAP-R2-05: shared
workspace-endpoint handling with W1 doctrine. GAP-R2-09: dialect gates.

**Evidence basis (verified from ethernaut corpus):** Yarn per-entry
`dependencies:` constraints; pnpm snapshots reference exact `name@version`
keys — the strongest edge evidence of any ecosystem.

**Tests:** 18 scenarios incl. workspaces, aliases, peer/optional.
**Oracle:** fresh YAML re-parse + resolution. **Benchmarks:** ethernaut
(real); synthetic pnpm workspace benchmark. **Hard gate:** npm suites +
NodeGoat artifact byte-equality after every commit.

## R2.4 — Go and Rust

**Scope:** `gomod.py` (go.mod requires: direct declarations verified;
`// indirect` membership; full graph from `go mod graph` artifacts when
available — GAP-R2-03), `cargo.py` (dependencies lists + source registry/git
identity, target qualifiers).

**Tests:** 18 scenarios incl. replace directives, indirect markers, multiple
versions, build/target deps. **Oracle:** fresh TOML/line parsers.
**Benchmarks:** wrongsecrets go modules (direct + membership acceptance;
full-graph acceptance conditional on GAP-R2-08 artifacts); synthetic Cargo
benchmark (multi-version + git source).

## R2.5 — Ruby and .NET

**Scope:** `gemfile.py` (constraint-line edges extending R1 W3's
classification work; GIT/PATH/PLUGIN limitation stays explicit), `nuget.py`
(exact resolved edges + TFM qualifiers from `packages.lock.json`; Direct/
Transitive types cross-checked against classification).

**Tests:** 18 scenarios incl. platform variants (Bundler semantics preserved),
TFM multiplicity. **Oracle:** fresh parsers. **Benchmarks:** railsgoat (real,
Task 6-validated classification baseline); synthetic NuGet benchmark
(multi-TFM).

## R2.6 — Cross-ecosystem integration validation

**Scope:** all extractors against the common contract: one multi-ecosystem
synthetic tree + every real benchmark re-scanned; per-ecosystem tallies in
`verified_edge_join` verified; cross-format consistency green everywhere;
vulnerability-intelligence support checks (§10: direct-vs-transitive
classification, depth, multiple introduction paths — as payload capability,
NOT policy changes).

**Acceptance:** §9 criteria verbatim: no fabricated verified edges, no
incorrect parent-instance selection, deterministic output, stable
fingerprints, correct PURLs, explicit ambiguity, correct summaries, npm
regression zero, consistent CycloneDX/JSON.

---

## Not authorized by this document

Any implementation, any branch creation, any merge/push. Each phase requires
separate approval with scope confirmed against this roadmap (master prompt §15).
