# R2_GAP_REGISTER.md
## R2.0 — Gap Register (new and carried) · 2026-11-12

Only gaps relevant to R2 are registered; Task 5 register (GAP-01..15) remains
the baseline. New IDs continue the sequence. Priority key as Task 5.

| ID | Gap | Impact | Severity | Recommended phase |
|---|---|---|---|---|
| GAP-01/02 | Graph extraction + join npm-only (carried from Task 5) | the core R2 objective | P1 | R2.1–R2.5 |
| GAP-R2-01 | **Pipfile.lock encodes no inter-package relationships** (verified: `default`/`develop` groups only) | Pipenv verified edges are impossible from this format — extractor must report UNSUPPORTED and never guess | P2 (honesty boundary) | R2.1 (disclosure) |
| GAP-R2-02 | **Maven/Gradle graphs require external resolved evidence** (`mvn dependency:tree`, `gradle dependencies`); poms/lockfiles alone are direct declarations / flat pins | verified edges conditional on artifact availability; absence must be disclosed, not bridged by guessing | P2 | R2.2 |
| GAP-R2-03 | **Go full module graph requires `go mod graph`**; go.mod alone yields direct requires + indirect membership | Go verified edges partial by default; MVS selection not reconstructible offline from go.mod | P2 | R2.4 |
| GAP-R2-04 | No real workspace corpus for pnpm/Cargo/.NET/Pipenv/Gradle-lockfile in the workspace | those ecosystems ship hand-authored fixtures + synthetic benchmarks only (documented) | P3 | each phase |
| GAP-R2-05 | CycloneDX endpoint resolution's workspace/file prefixes are npm-specific (`pkg:npm-workspace/…`) | Yarn/pnpm workspace endpoints need contract-level handling (resolve-to-member or drop-and-count per W1 doctrine) | P3 | R2.3 |
| GAP-R2-06 | PyPI name normalization (PEP 503 `[-_.]+ → -`) not yet in the join's identity matcher | without it, poetry/uv edges mis-match parser-emitted names (e.g. `typing_extensions` vs `typing-extensions`) | P1 (blocks R2.1 correctness) | R2.1 |
| GAP-R2-07 | npm engine output lacks the common-contract fields (ecosystem/scope/qualifiers/ambiguity) | adapter layer needed; engine itself untouched (no demonstrated defect) | P3 | R2.1 (with contract) |
| GAP-R2-08 | `go mod graph` / Maven / Gradle resolution artifacts absent from workspace corpus | Go full-graph and Java verified edges unvalidatable against real resolved data until artifacts are produced with the native tools (requires network/tooling, offline constraint applies) | P2 | R2.2/R2.4 acceptance |
| GAP-R2-09 | Yarn Berry (`__metadata`) vs v1 dialects; pnpm v5 vs v6+ layouts | version-gated parsing per dialect; samples only cover v1 yarn | P3 | R2.3 |
| GAP-R2-10 | Dev/optional/peer edge disclosure for npm (GAP-06 carried) | now generalizes: every extractor must classify scope and disclose what it does NOT edge | P2 | each phase |

**Carried unchanged:** GAP-03 (reachability, R4), GAP-05 (SPDX, R3),
GAP-08 (ambiguity surfacing, R3), GAP-10 (27 pre-existing failures, R5),
GAP-13 (doc hash fix).
