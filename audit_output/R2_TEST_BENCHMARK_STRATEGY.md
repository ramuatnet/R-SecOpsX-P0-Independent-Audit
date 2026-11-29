# R2_TEST_BENCHMARK_STRATEGY.md
## R2.0 — Test, Fixture and Benchmark Strategy · 2026-11-12

**Principle (master prompt §8): never validate an extractor exclusively
against its own output.** Every extractor gets (a) hand-authored positive and
negative fixtures, (b) an independently implemented oracle, and (c) real-world
corpus scans with cross-format checks.

## 1. Fixture suites (per extractor, hand-authored)

All 18 required scenarios (§8) are mapped into per-extractor test files
`tests/test_lock_graph_<ecosystem>.py` under
`tests/fixtures/lock_graph/<ecosystem>/`:

| # | Scenario | Fixture shape per ecosystem |
|---|---|---|
| 1–3 | Direct / 1-level / multi-level | chain fixtures (A→B→C) |
| 4 | Multiple parents | two parents declaring one child |
| 5 | Duplicate child versions | two resolved versions, constraint picks each for a different parent |
| 6 | Multiple versions of same parent | parent at 2 versions, both declaring the child (F-1 case) |
| 7 | Scoped/namespaced | npm scope, Maven group:artifact, Go domain/path |
| 8 | Missing versions | child entry without version → UNRESOLVED |
| 9 | Optional deps | Poetry extras/markers, npm optional, Cargo optional |
| 10 | Dev deps | Poetry dev groups, Pipfile develop, Cargo dev-deps, Yarn dev |
| 11 | Platform-specific | Cargo target, NuGet TFM, Poetry python markers |
| 12 | Replacements/aliases | Go replace, Yarn aliases, Maven exclusions |
| 13 | Malformed lockfile | truncated/invalid TOML/YAML → EXTRACTION_ERROR disclosed, scan survives |
| 14 | Missing relationship evidence | membership-only body → NO_VERIFIED_EDGES |
| 15 | Ambiguous parent resolution | constraint matching ≥2 instances → AMBIGUOUS, no arbitrary pick |
| 16 | Cyclic/invalid graph input | A→B→A → edges emitted as declared (cycles are legal data), no infinite walk |
| 17 | Duplicate records | repeated declarations → deduped by fingerprint, tallied |
| 18 | Incomplete metadata | missing name/source fields → INVALID counted, not invented |

Negative tests assert the five-way distinction is never violated: no
AMBIGUOUS/UNRESOLVED/UNSUPPORTED edge is ever stamped as a parent; no
heuristic re-entry; provenance remains reason-only.

## 2. Independent oracles

One oracle per ecosystem, staged under `audit_output/staging/`
(validation instruments, outside tests/ and tools/), each re-implementing the
ecosystem's resolution from first principles without importing the extractor:

- `oracle_poetry.py`, `oracle_uv.py` — TOML re-parse, independent constraint
  satisfaction (specifier semantics implemented fresh, not imported from
  packaging libraries used by the extractor).
- `oracle_yarn.py`, `oracle_pnpm.py` — independent YAML re-parse + resolution.
- `oracle_maven.py`, `oracle_gradle.py` — parse dependency-tree artifacts
  with independent indentation/tree parsing; cross-check pom declarations.
- `oracle_gomod.py` — go.mod re-parse; where `go mod graph` artifacts are
  available, diff full module graph against extraction.
- `oracle_cargo.py`, `oracle_gemfile.py`, `oracle_nuget.py` — same pattern.

Each oracle reports the §8 metric set: expected / extracted / correct /
incorrect / missing / invented / ambiguous / unresolved. Acceptance: 0
incorrect, 0 invented, 0 missing on VERIFIED edges; ambiguity counts match.

## 3. Benchmark corpus

Real repositories already in the workspace (no new downloads; hashes recorded
at acceptance):

| Ecosystem | Benchmark | Location |
|---|---|---|
| Poetry | Damn-Vulnerable-RESTaurant-API-Game | `prodtest/Damn-Vulnerable-RESTaurant-API-Game-main` |
| uv | flask | `prodtest/flask` |
| Yarn | ethernaut | `prodtest/ethernaut` |
| Go | wrongsecrets (aws/azure/gcp) | `prodtest/wrongsecrets-master` |
| Maven | spring-petclinic, WebGoat, wrongsecrets, BenchmarkJava | `prodtest/*` |
| Gradle | spring-petclinic | `prodtest/spring-petclinic` |
| Ruby | railsgoat | `prodtest/railsgoat-main` (Task 6-validated) |
| pnpm / Cargo / .NET / Pipenv / Gradle-lockfile | no real corpus in workspace | hand-authored synthetic benchmark fixtures (documented as such) |

Per-benchmark record (committed with each phase's acceptance report):
repository reference, lockfile sha256, expected inventory, expected
relationships (oracle-derived), extractor results, comparison report.
`crossformat_check.py` and the NodeGoat oracle run against every benchmark
scan as standing gates.

## 4. Regression gates (per phase)

1. New extractor tests green (red-first).
2. npm suites byte-stable: evidence/quarantine/join/F-123/ref-resolution/
   Gemfile/provenance suites + full NodeGoat artifact equality.
3. Targeted set (123) + parity render (5) green.
4. Full regression failure-identity diff vs the standing 27-failure baseline —
   zero new identities.
5. Cross-format checks green on every benchmark scan.
6. Benchmarks: `dependencies[]`/join/provenance counts disclosed before/after
   per ground rules 2/7.
