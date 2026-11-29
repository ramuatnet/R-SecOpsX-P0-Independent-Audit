# R2_4_DELIVERY_REPORT.md
## R2.4 — Go and Rust Verified Dependency Graph Extraction · 2026-11-14

**Scope:** user-approved R2.4 (Go: go.mod / go.sum / go mod graph; Rust:
Cargo.toml / Cargo.lock / cargo metadata). Branch
`feature/r2-multiecosystem-graph`, HEAD `952ab20` (R2.4b). No merges, no
pushes, no history rewrites; R1/R2.1/R2.2/R2.3 commits and the
`r1-validated-20261112` tag verified intact; pre-existing dirty state
preserved; **established extractors, contract, versions matcher, join and
npm engine byte-for-byte untouched** since the accepted R2.3 state
(`git diff f38b7d8 HEAD` over those files: empty).

---

## 1. Architecture decisions

- **Reuse, no fork:** both extractors emit the R2 contract envelope
  (`extraction_result` / `build_edge`), build purls exclusively through
  `scanner.purl` (which already maps `go`→`golang` and
  `cargo`/`crates.io`→`cargo`), and join through the existing
  ecosystem-scoped `join_verified_edges` (whose alias table already
  contained `golang` and `crates.io`). Zero join/contract changes.
- **Ecosystem labels match membership rows:** Go edges carry
  `ecosystem="golang"`, Cargo edges `ecosystem="crates.io"` — exactly the
  canonical labels `normalize_ecosystem()` assigns to membership records,
  so join matching is direct.
- **Evidence tiers, honestly separated:**
  - Go: `go mod graph` output (registered `go-mod-graph.txt`) = resolved
    instance-to-instance edges → VERIFIED on identity parse;
    `go.mod` = direct/indirect declarations + replace/exclude, tallied and
    disclosed, NEVER edges (the require-parent is the main module, not a
    lockfile component — no synthetic root); `go.sum` = checksum list,
    membership only, NEVER edges (approved constraint).
  - Rust: `Cargo.lock` (formats 1–4; absent version key treated as format
    1 with disclosure) = resolved parent-child evidence; `Cargo.toml` =
    manifest declarations tallied per block with source kinds, renames and
    workspace inheritance, NEVER edges.
- **Registry dispatch:** `go-mod-graph.txt`, `go.mod`, `go.sum`,
  `Cargo.lock`, `Cargo.toml` added to `LOCKFILE_NAMES` — discovery and
  envelopes flow through the existing one-walk/registry path with no
  main.py changes.

## 2. Evidence semantics (mandate coverage)

| Requirement | Implementation |
|---|---|
| Go: direct vs resolved transitive | go.mod tallies direct/indirect separately; go mod graph carries resolved edges |
| Go: indirect markers | `// indirect` counted per require (`indirect_declarations`) |
| Go: multiple versions | graph lines are instance-keyed (`mod@ver → mod@ver`) — coexist naturally |
| Go: replacements | replace directives recorded verbatim (module vs local targets distinguished) as substitution evidence, never edges; graph output shows post-replacement identities |
| Go: /vN major-version suffixes | path suffix travels verbatim in the identity (`app.example/thing/v2@v2.3.0` fixture-verified) |
| Go: local replacements | one-token right side = filesystem path, disclosed `[local filesystem path]` |
| Go: escaped module paths | `!x` → `X` decoded so `github.com/!burnt!sushi` == `github.com/BurntSushi` (fixture + oracle-verified) |
| Go: go.sum ≠ relationships | membership envelope only — never edges (constraint honored structurally) |
| Rust: multiple versions | same-name instances coexist; explicit-version dep entries resolve exactly |
| Rust: renamed dependencies | Cargo.lock references REAL identities; manifest renames disclosed per entry (`declared as 'X' for real package 'Y'`) |
| Rust: workspace | one lock covers all members naturally; manifest workspace members/definitions/inheritance tallied (17 inherited in argip_collector, real evidence) |
| Rust: target-specific | manifest `target.<triple>` blocks counted; the LOCK does not record targets — disclosed, scope never invented |
| Rust: optional features | the lock records only ACTIVATED optionals — disclosed limitation |
| Rust: registry/git/path | parent `source` string preserved (`source_kind`: registry/git/path) |
| Rust: no manifest-only edges | Cargo.toml envelope NEVER emits edges |
| Confidence states | VERIFIED/AMBIGUOUS/UNRESOLVED/UNSUPPORTED/INVALID all preserved; Cargo versionless multi-instance entries are the Rust AMBIGUOUS case (candidates disclosed); Go graph ambiguity is structurally impossible (documented) |

## 3. Commits and changed files

| Commit | Files |
|---|---|
| `ad93e5e` (R2.4a Go) | `analysis/lock_graph/gomod.py` (new), `tests/test_lock_graph_gomod.py` (new, 18 tests), `tools/oracle_go.py` (new), `analysis/lock_graph/registry.py`, `tests/test_lock_graph_contract.py` |
| `952ab20` (R2.4b Rust) | `analysis/lock_graph/cargo.py` (new), `tests/test_lock_graph_cargo.py` (new, 20 tests), `tools/oracle_cargo.py` (new), `analysis/lock_graph/registry.py`, `tests/test_lock_graph_contract.py` |

Both oracles are fresh implementations with **zero shared symbols** with
their extractors (verified by module-level name comparison), mirroring the
R2.3 instrument pattern.

## 4. Test inventory (38 new tests)

- **Go (18):** the 16 mandatory scenario classes mapped to Go reality and
  disclosed — graph chains, multiple parents/versions, /v2 suffixes,
  +incompatible, escaping, versionless UNRESOLVED, malformed counting,
  duplicate dedupe, exact-instance semantics (no AMBIGUOUS), go.mod
  declaration envelope (direct/indirect/replacements/excludes tallies,
  local replacement disclosure, non-go.mod rejection), go.sum membership
  envelope, dispatch, determinism, vocabulary. All fixtures SYNTHETIC.
- **Cargo (20):** resolved chains, explicit-version disambiguation across
  multiple instances, source-hint resolution, path provenance, multiple
  parents, versionless AMBIGUOUS with candidates, missing identity,
  duplicate dedupe, format gate (v3/v4/absent-key=v1/unsupported/garbage
  TOML), scope=unknown never invented, Cargo.toml tallies (blocks,
  renames, workspace members/definitions/inheritance, target blocks),
  rename disclosure, dispatch, determinism, vocabulary. All fixtures
  SYNTHETIC.

## 5. Independent oracle results (real corpus)

**Go — 11 real corpus files, all PASS** (`audit_output/logs/r24/`):
go.mod declaration tallies and go.sum memberships, extractor ==
independent oracle exactly:

| Evidence | Membership | Direct | Indirect | go.sum membership |
|---|---|---|---|---|
| crAPI community | 19 | 8 | 11 | 114 |
| crAPI gateway-service | 3 | 0 | 3 | 3 |
| wrongsecrets aws / azure / gcp | 35 / 35 / 36 | 1 / 1 / 1 | 34 / 34 / 35 | 59 / 59 / 86 |
| wrongsecrets sort_contributors | 0 | 0 | 0 | (no go.sum in corpus — skipped) |

`go mod graph` real artifacts are NOT generatable (no `go` CLI — GAP-R2-08);
graph-file coverage is fixture-based and disclosed.

**Rust — 6 real corpus files, all PASS:**

| Evidence | Result |
|---|---|
| project `rust/Cargo.lock` (format 4, 65 packages) | **125/125 VERIFIED edges, 0 wrong/missing/invented/ambiguous-mismatch** |
| corpus `vulnerable/Cargo.lock` (format 3) | 1 package, 0 declared deps — 0 edges (correct) |
| argip-platform workspace + 4 member Cargo.toml | all declaration tallies exact (root workspace: 17 definitions; collector: 22 declarations incl. 17 workspace-inherited) |

## 6. Regression gates

| Gate | Result |
|---|---|
| npm byte-stability | double-run sha256-identical `682e6cae…` — unchanged from R2.3 |
| Targeted suites (Go/Cargo/pnpm/Yarn/Poetry/uv/Maven/Gradle/contract/join/CDX/FND-03) | 200 passed |
| Full regression | **4,965 passed / 27 failed / 67 skipped** (23:23) |
| Failure-identity diff vs 27-baseline | **27/27 identical, 0 new, 0 gone** |
| Test-count reconciliation | 4,927 + 38 new defs = **4,965** — exact |
| Clean-checkout reproduction | temp worktree at `952ab20`: 109/109 targeted tests (worktree removed) |
| Established behavior | yarn/pnpm/poetry/uv/maven/gradle/contract/versions/npm engine untouched (`git diff f38b7d8 HEAD` empty over those files) |

## 7. Outstanding limitations (kept registered, NOT silently resolved)

1. **Gradle `(n)` marker defect (R2.2 F-1, Medium latent)** — still
   registered, `gradle.py:78` unchanged; red-first remediation remains a
   prerequisite before any real Gradle evidence is accepted VERIFIED
   (GAP-R2-08 closure gate).
2. **pnpm project-committed real-world benchmark: NOT_ESTABLISHED** — the
   real pnpm evidence remains the tool-generated (pnpm import) NodeGoat
   artifact; no project-committed pnpm lockfile exists in the corpus.
3. **Go real graph evidence: NOT_GENERATABLE here** — no `go` CLI
   (GAP-R2-08); `go mod graph` coverage is synthetic-fixture only; real
   go.mod/go.sum envelope validation is real (above). A committed
   `go-mod-graph.txt` from any real build would close this.
4. **Rust `cargo metadata`: NOT_GENERATABLE here** — no `cargo` CLI;
   dep-kind (normal/dev/build) and target-specificity in EDGES require
   metadata evidence; Cargo.lock edges carry scope=unknown by design. A
   committed `cargo metadata --frozen` JSON from a real build would close
   this.
5. **Rust optional features**: only ACTIVATED optionals appear in a
   lockfile — absence is not evidence of absence for other feature sets.
6. Previously disclosed coverage limitations (Gemfile direct-stamp
   evidence inconsistency D-005 follow-up, remaining membership-only
   ecosystems) unchanged.

## 8. R2.5 readiness recommendation

R2.4 delivered complete: both ecosystems implement the approved evidence
tiers, 38 new tests pass, both independent oracles agree exactly on all
real corpus evidence, the full-regression failure set is byte-identical to
the 27-baseline, and nothing established was modified. **R2.5 may be
approved separately.** Suggested next-phase candidates from the R2.0
roadmap remain: registry-restraint constraints (R-3) hardening, Gemfile
evidence repair (D-005), or the Gradle `(n)` red-first remediation that
gates GAP-R2-08 closure.

Stopping here — R2.4 complete only. Awaiting separate approval for R2.5.
