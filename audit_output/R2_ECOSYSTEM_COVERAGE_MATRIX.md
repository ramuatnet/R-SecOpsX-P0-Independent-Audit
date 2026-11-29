# R2_ECOSYSTEM_COVERAGE_MATRIX.md
## R2.0 — Ecosystem Coverage Matrix · 2026-11-12

**Mode:** planning only. Evidence column cites the actual format structure
(verified from workspace corpus samples or existing parser internals) — the
load-bearing honesty input for R2 scoping.

Legend — Evidence tier:
**E** exact-resolved (child pinned verbatim in parent record) ·
**C** constraint-resolvable (parent declares name+constraint; the lockfile
also holds the resolved universe) ·
**R** resolved-evidence-required (graph only from external resolution output) ·
**M** membership-only (no inter-package relationships encoded).

| Pri | Ecosystem | Source | Evidence tier | Relationship structure (verified) | Membership today | Direct class today | Verified edges (R2 target) | Multi-version | Real corpus in workspace |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Poetry | `poetry.lock` | **C** | per-package `[package.dependencies]` (name + constraint + markers + extras) resolved against `[[package]]` entries | ✓ | ✓ | **YES** (constraint-resolution; markers scope evidence; multi-match → ambiguity) | ✓ (multiple `[[package]]` entries) | DVAP (`Damn-Vulnerable-RESTaurant-API-Game-main`) |
| 1 | uv | `uv.lock` | **C** | `[package.metadata].requires-dist` (name + specifier + marker) resolved against `[[package]]` | ✓ | ✓ | **YES** | ✓ | flask |
| 1 | Pipenv | `Pipfile.lock` | **M** | `default`/`develop` groups only — **no inter-package relationships encoded** | ✓ | ✓ (group-aware) | **NO — UNSUPPORTED, disclosed** (§7 rule: report, don't guess) | n/a | none found |
| 2 | Maven | `pom.xml` + resolved evidence | **R** (pom alone: direct declarations only) | pom declares direct deps w/ scopes/exclusions; transitive graph requires resolved output (`mvn dependency:tree`) | ✓ | ✓ | **CONDITIONAL** — verified edges from dependency-tree artifacts when present; disclosed membership+direct otherwise | ✓ | 4 pom.xml (spring-petclinic, WebGoat, wrongsecrets, BenchmarkJava) |
| 2 | Gradle | `gradle.lockfile` / build.gradle + resolved evidence | **R** (lockfiles are flat resolved versions) | flat per-configuration version pins; parent map requires `gradle dependencies` output | partial | partial | **CONDITIONAL** — same model as Maven | ✓ | spring-petclinic (build.gradle; no lockfile) |
| 3 | Yarn | `yarn.lock` v1/Berry | **C** | per-entry `dependencies:` (name + constraint) resolved against entries; several entries per name allowed | ✓ | ✓ | **YES** (incl. workspace/alias handling; Berry `__metadata` gate) | ✓ | ethernaut |
| 3 | pnpm | `pnpm-lock.yaml` | **E** | `snapshots:` entries key `name@version`; `dependencies:` reference exact `name@version` keys | ✓ | ✓ | **YES** (strongest evidence; importers/peer sections for workspaces) | ✓ | none found |
| 4 | Go | `go.mod` + `go.sum` (+ `go mod graph`) | **R→C hybrid** (go.mod: direct requires + `// indirect` membership; full graph needs `go mod graph`) | require blocks; MVS selection not encoded | ✓ | ✓ | **PARTIAL** — direct declarations verified from go.mod; full parent graph conditional on `go mod graph` artifact; disclosed | ✓ (module paths) | wrongsecrets (aws/azure/gcp) |
| 4 | Rust | `Cargo.lock` | **C** | `[package] dependencies = [names (+ optional req)]` resolved against `[[package]]` entries | ✓ | partial | **YES** (registry/git/source identity preserved) | ✓ | none found |
| 5 | Ruby | `Gemfile.lock` | **C** | 6-space constraint lines under each spec = that gem's declared deps; resolved against the flat specs list | ✓ (W3 classification) | ✓ (W3 DEPENDENCIES) | **YES** (extends W3's work; GIT/PATH/PLUGIN limitation stays explicit) | ✓ | railsgoat (Task 6-validated) |
| 5 | .NET | `packages.lock.json` | **E** | `dependencies.<tfm>.<pkg>.dependencies` exact `name/version` + Direct/Transitive types | ✓ | ✓ | **YES** (TFM qualifiers preserved; strongest evidence) | ✓ | none found |

## Support-level summary (per prompt §4's five distinctions)

| Ecosystem | Membership | Direct classification | Verified parent-child graph | Provenance | Multi-version |
|---|---|---|---|---|---|
| Poetry | ✓ (T2) | ✓ (T2) | **R2.1** | via join + W2 | ✓ |
| uv | ✓ (T2) | ✓ (T2) | **R2.1** | via join + W2 | ✓ |
| Pipenv | ✓ (T2) | ✓ (T2) | **never from format — UNSUPPORTED disclosed** | membership-only | ✓ |
| Maven | ✓ (T2) | ✓ (T2) | **R2.2 conditional** (resolved evidence) | via join + W2 | ✓ |
| Gradle | partial (T2) | partial | **R2.2 conditional** (resolved evidence) | via join + W2 | ✓ |
| Yarn | ✓ (T2) | npm-ecosystem rules | **R2.3** | via join + W2 | ✓ |
| pnpm | ✓ (T2) | npm-ecosystem rules | **R2.3** | via join + W2 | ✓ |
| Go | ✓ (T2) | ✓ (T2) | **R2.4 partial** (go.mod direct + optional `go mod graph`) | via join + W2 | ✓ |
| Rust | ✓ (T2) | partial | **R2.4** | via join + W2 | ✓ |
| Ruby | ✓ (T2) | ✓ (R1 W3) | **R2.5** | via join + W2 | ✓ |
| .NET | ✓ (T2) | partial | **R2.5** | via join + W2 | ✓ |

**Honesty rule enforced by this matrix:** no ecosystem enters an
implementation phase claiming graph support beyond its evidence tier; tiers
M and R carry their limitations into the join disclosure and every report.
