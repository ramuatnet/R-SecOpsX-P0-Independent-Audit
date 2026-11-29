# R2_4_FINAL_REVIEW.md
## R2.4 Final Review — Go and Rust Verified Dependency Graph Extraction · 2026-11-14

**Review mode:** strictly read-only (`V-013`). No source/test/fixture
changes, no commits, no branches, no merges, no pushes. All evidence
independently re-derived at HEAD `952ab20` — the full regression was
re-run inside this review (21:58), both real-corpus oracle runs were
reproduced, and mandated behaviors were probed directly rather than
trusted from the delivery report.

---

## 1. Executive verdict

**ACCEPTED-QUALITY — R2.5 READY FOR APPROVAL (with three Low findings and
standing evidence-tier limitations disclosed).**

Both extractors implement the approved evidence tiers faithfully and are
validated against real corpus evidence: Go envelope validation on 11 real
corpus files, Rust resolved-edge validation on the project's own format-4
lockfile (125/125 verified edges) plus format-3 corpus lock and real
workspace manifests. The full-regression failure set is byte-identical to
the established 27-baseline. The established npm/Yarn/pnpm/Poetry/uv/
Maven/Gradle behavior, contract, PURL authority and join are untouched.
The critical evidence-tier question is answered plainly: **zero real
`go mod graph` artifacts exist** — Go graph-tier coverage is fixture-based
and was disclosed as such by the delivery; the real-world Go evidence is
the go.mod/go.sum envelope validation only.

---

## 2. Commit and repository integrity

| Item | Result |
|---|---|
| Commits | `ad93e5e` (R2.4a Go, full hash `ad93e5eeaa66…`) and `952ab20` (R2.4b Rust, full hash `952ab2009111…`) on `feature/r2-multiecosystem-graph`, parent `f38b7d8` (R2.3fix-c) — linear, no rewrites |
| Changed-file inventory | ad93e5e: gomod.py (+353), registry.py (+7), pin test (+3), gomod tests (+291), oracle_go.py (+209). 952ab20: cargo.py (+372), registry.py (+5), pin test (+1), cargo tests (+375), oracle_cargo.py (+229). Scope matches the approved R2.4 mandate — no unrelated modifications |
| Preservation | R1 tag `r1-validated-20261112` → `c350b07` ✓; R2.1 (`b179eb5..1bcd061`), R2.2 (`8977f77..9adbefc`), R2.3 (`05b4e89..f38b7d8`) all present; yarn/pnpm last-touched commits are R2.3-era ✓ |
| Established behavior | `git diff f38b7d8 HEAD` over yarn.py/pnpm.py/poetry.py/uv.py/maven.py/gradle.py/contract.py/versions.py + their tests + npm engine: **empty** |
| Pre-existing state | `M data/.vuln_cache.json` and untracked corpora preserved; no new tracked-state pollution |

---

## 3. Go findings

**Behavior verification (direct probes at HEAD, read-only):**
- Escaped module paths: `github.com/!burnt!sushi/toml` decodes to
  `github.com/BurntSushi/toml` ✓ (VERIFIED edge identity); malformed
  escapes (`!BurntSushi` — uppercase after `!`, never produced by real Go
  tooling) are kept verbatim rather than guessed ✓ honest.
- `/v2` major-version suffix: travels verbatim in the identity
  (`app.example/thing/v2@v2.3.0`) ✓.
- `+incompatible` versions: verbatim ✓.
- Replacements: two-token right side → module target; one-token → local
  filesystem path; both disclosed as substitution evidence with exact
  verbatim text, never edges ✓. Note: quoted paths with spaces would
  defeat the token split — go.mod does not quote; accepted as fixture-level
  behavior.
- Versionless graph halves: UNRESOLVED with the declared name preserved ✓;
  non-two-token garbage lines counted invalid ✓.
- go.sum: `/go.mod` hash variants dedupe to one module@version ✓;
  membership-only envelope with the approved never-edges constraint
  enforced structurally ✓.
- go.mod declarations: direct/indirect markers tallied per require; the
  require-parent is the main module — no edges, no synthetic root ✓.

**Evidence-tier classification (the critical question):**

| Evidence | Tier |
|---|---|
| `go mod graph` resolved-edge tier | **Fixture-based only. Independently verified count of real `go mod graph` artifacts available in the environment/corpus: 0.** No `go` CLI exists; corpus search (including log/txt artifacts) found none outside the review's own probe files. The delivery report disclosed this accurately. |
| go.mod declaration envelope | **Real-world validated**: 6 real corpus files (crAPI ×2, wrongsecrets ×4) — extractor == independent oracle exactly |
| go.sum membership envelope | **Real-world validated**: 5 real corpus files — exact |

**F-R4-A (Low):** non-graph content in a `go-mod-graph.txt`-named file
answers `NO_VERIFIED_EDGES` (invalid records tallied) rather than
`UNSUPPORTED_FORMAT`; the distinction is cosmetic (both are disclosed,
no-edges) but the envelope vocabulary could be stricter.

---

## 4. Rust findings

**Behavior verification:**
- Format gates: 1 (absent version key, disclosed), 2, 3, 4 accepted —
  probes confirm format 2 parses with resolved edges; unknown versions
  (99) answer UNSUPPORTED; non-TOML → EXTRACTION_ERROR ✓.
- Multiple versions: same-name instances coexist; explicit-version dep
  entries resolve their exact instance (fixture + real lock agree) ✓.
- Source-hint disambiguation: `name version (source)` entries narrow
  multi-instance resolution ✓.
- Renamed dependencies: Cargo.lock references real identities; manifest
  renames disclosed per entry ✓ (argip collector real evidence).
- Workspace: one lock covers all members; manifest members/definitions/
  inheritance tallied (17 workspace-inherited in the real collector
  manifest) ✓.
- Registry/git/path provenance: parent `source` string preserved with
  `source_kind` classification; path = absent source key ✓.
- Ambiguity: versionless entries naming multiple instances → AMBIGUOUS
  with candidates, no fingerprint ✓; missing → UNRESOLVED
  CHILD_NOT_IN_LOCKFILE ✓.
- Dependency-kind/target limitations: real lock edges carry
  `scope=unknown` exclusively (verified on the 125-edge real run); the
  limitation text discloses kinds/targets require `cargo metadata` ✓.

**Cargo.lock-alone vs `cargo metadata` assessment:**

| Establishable from Cargo.lock alone | Requires `cargo metadata` (not generatable — no CLI) |
|---|---|
| resolved parent-child edges; instance disambiguation; AMBIGUOUS multi-instance; source provenance per package; workspace coverage; lock format | dependency KINDS on edges (normal/dev/build are merged in the lock); target specificity of edges; feature-activation semantics beyond the recorded set; renamed-dep → edge mapping (manifest-side only today); direct-vs-transitive classification relative to a scan root |

**F-R4-B (Low):** child-side source provenance is not emitted on edges —
only the parent's `source`/`source_kind` travel; the child's resolved
source (e.g. a git-sourced instance) exists in the extractor's universe
but is not attached to the edge. Identity correctness is unaffected
(exact name@version; multi-source duplicates already surface as
AMBIGUOUS), but "preserve source identity and provenance" is only fully
honored parent-side.

**F-R4-C (Low):** AMBIGUOUS candidate lists can contain duplicate strings
when two instances share name+version but differ by source — a versionless
entry yields candidates `['d@1.0.0', 'd@1.0.0']` (probed). The AMBIGUOUS
decision itself is correct; the disclosed candidate list should dedupe
(identity = name@version for purl purposes), matching the R2.3 yarn
candidate-dedupe convention.

---

## 5. Oracle independence

- **Shared imports/symbols:** Go oracle vs extractor — zero overlap
  beyond stdlib; Cargo oracle vs extractor — shares only `tomllib` (stdlib
  TOML decoding; both must read the same file format; precedent:
  oracle_poetry used the same tomllib as its extractor and was accepted in
  R2.1). All identity parsing, resolution, ambiguity and counting logic is
  independently implemented (token-walk vs regex/walk variants; verified
  by module-level name comparison).
- **Assumption comparison:** both sides independently model the contract
  semantics — exact/unique/source-hint → VERIFIED, versionless multi-
  instance → AMBIGUOUS, misses → UNRESOLVED, contract purl rule. No
  marker-handling assumption is mirrored (Go graph has no markers; Cargo
  entries have no markers to misinterpret).
- **Real-corpus reproduction (this review, at HEAD):**
  - Go: **11/11 real files PASS** (6 go.mod declaration tallies + 5 go.sum
    memberships — crAPI, wrongsecrets).
  - Cargo: **4/4 real files PASS** (project format-4 lock 125/125
    VERIFIED, corpus format-3 lock, argip workspace + collector manifests).
- Oracle blind-spot note: both sides would miss a shared *dialect*
  misunderstanding (e.g. an unrecorded Cargo.lock dependency-entry
  spelling); the mitigation is that the real-evidence runs (project lock
  generated by real Cargo) exercise genuine tool output for the v4 format.

---

## 6. Test and regression evidence

| Check | Result (this review) |
|---|---|
| Targeted suites (Go/Cargo/pnpm/Yarn/Poetry/uv/Maven/Gradle/contract/join/CycloneDX/FND-03) | 200 passed |
| npm byte-stability | double-run sha256 `682e6cae…` — identical to the R2.3-era hash |
| PURL authority | `pkg:golang/github.com/BurntSushi/toml@v0.3.1`, `pkg:cargo/serde@1.0.200` — single authority, correctly typed |
| Full regression (independent re-run, 21:58) | **4,965 passed / 27 failed / 67 skipped** |
| Failure identities vs baseline | **27/27 identical, 0 new, 0 gone** |
| Ecosystem-scoped join | join aliases pre-contained golang/crates.io; contract edges flow through the R2.1 CycloneDX bridge (targeted tests green) |

---

## 7. Severity-ranked limitations and findings

| ID | Severity | Summary |
|---|---|---|
| F-R4-A | Low | non-graph `go-mod-graph.txt` content answers NO_VERIFIED_EDGES rather than UNSUPPORTED_FORMAT (cosmetic envelope vocabulary) |
| F-R4-B | Low | child-side source provenance not emitted on edges (parent-side only) |
| F-R4-C | Low | AMBIGUOUS candidate lists may repeat same name@version strings for multi-source instances (decision correct; disclosure should dedupe) |
| L-1 | Medium (standing) | **Go native graph evidence: NOT_GENERATABLE** — no `go` CLI (GAP-R2-08); independently verified **0 real `go mod graph` artifacts**; graph-tier coverage is fixture-based; real-world Go validation = go.mod/go.sum envelopes only (11 real files) |
| L-2 | Medium (standing) | **Rust cargo metadata: NOT_GENERATABLE** — no CLI; dep-kind/target edge evidence needs metadata; scope=unknown by design |
| L-3 | Medium (standing) | **pnpm project-committed real-world benchmark: NOT_ESTABLISHED** (tool-generated import artifact only) |
| L-4 | Medium (standing) | **Gradle `(n)` marker defect (R2.2 F-1)** — `gradle.py:78` unchanged; red-first remediation remains the GAP-R2-08 closure prerequisite |

None of the standing limitations were silently marked resolved; all four
are restated here with the review's own verification behind them.

---

## 8. R2.5 readiness recommendation

**R2.4 is accepted-quality and R2.5 is ready for separate approval.** The
Low findings (F-R4-A/B/C) are bounded disclosure-hygiene items that can be
batched into a future remediation pass; none affects edge correctness,
join behavior, or the regression posture. The evidence-tier limitations
are inherent to the offline environment and accurately disclosed in the
delivery report.

Suggested R2.5 candidates (from the R2.0 roadmap and this review): the
Gradle `(n)` red-first remediation (closes GAP-R2-08's Gradle leg, gates
real Gradle evidence), the Low-finding hygiene batch, or NuGet
(lockfile-based) extraction continuing the coverage matrix.

---

### Summary (≤10 bullets)

- Integrity: `ad93e5e` + `952ab20` verified on `f38b7d8`; inventories exact; R1 tag/R2.1–R2.3 preserved; established behavior byte-untouched.
- **Go evidence tiers honest:** 0 real `go mod graph` artifacts independently available (no CLI, none in corpus) — graph tier is fixture-based and was disclosed as such; go.mod/go.sum envelopes ARE real-world validated (11/11 oracle PASS reproduced).
- Go behaviors probe-verified: escaping, /v2, +incompatible, local/module replacements, versionless UNRESOLVED — all correct at HEAD.
- **Rust:** format 1–4 gates verified by probe; real project lock 125/125 VERIFIED reproduced; provenance/ambiguity/workspace tallies exact; scope=unknown never invented.
- Cargo.lock-alone vs metadata assessment compiled: kinds/targets/features require `cargo metadata` (not generatable here).
- Oracles independent (Go zero-overlap; Cargo shares only stdlib `tomllib`, R2.1 precedent); real-corpus reproductions PASS (Go 11/11, Cargo 4/4).
- Findings: three Low disclosure-hygiene items (F-R4-A envelope vocabulary, F-R4-B child-side provenance, F-R4-C candidate dedupe) — none affects correctness.
- Standing limitations preserved verbatim: Gradle `(n)`, pnpm real-world benchmark, Go graph artifacts, cargo metadata — none marked resolved.
- Regression reproduced inside the review: 4,965/27/67, identities 27/27 identical to baseline; npm byte-stability unchanged; PURL/join/CycloneDX green.
- **Verdict: ACCEPTED-QUALITY — R2.5 READY FOR APPROVAL.** Stopping; awaiting explicit approval.

Report: `audit_output/R2_4_FINAL_REVIEW.md`. Stopping — strictly read-only, awaiting approval.
