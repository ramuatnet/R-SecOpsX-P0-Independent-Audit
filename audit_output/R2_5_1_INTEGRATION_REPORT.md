# R2_5_1_INTEGRATION_REPORT.md
## Controlled Integration of fix/r251-ruby-defects into feature/r2-multiecosystem-graph · 2026-11-15

**Authorization:** user-approved controlled integration after the R2.5.1
final review was accepted (`R2_5_1_FINAL_REVIEW.md`, V-015).

---

## 1. Pre-integration verification

| Check | Result |
|---|---|
| Remediation branch tip | `cc28ddb8562563ca6eb135bba6aca3c6e8d19aa3` ("R2.5.1: bounded Ruby/Bundler defect remediation") |
| Parent of `cc28ddb` | `fa277047e0fbaa5f8370266bcfc33c0c3a73e13d` (R2.5b) — direct parent ✓ |
| Branch containment | `git rev-list fa27704..fix/r251-ruby-defects --count` = **1** — the branch contains ONLY the approved R2.5.1 commit ✓ |
| Feature branch pre-merge HEAD | `fa277047e0fbaa5f…` ✓ |
| Fast-forward possible | `git merge-base --is-ancestor` → yes; `--ff-only` used — **no merge commit created** ✓ |
| Tags | `r1-validated-20261112` → `c350b07` intact ✓ |
| Pre-existing state | `M data/.vuln_cache.json` + untracked corpora preserved; R2.5 commits (`f4e7dca`, `fa27704`) and all R2.1–R2.4 commits untouched ✓ |

## 2. Integration

`git checkout feature/r2-multiecosystem-graph` → `git merge --ff-only
fix/r251-ruby-defects` — fast-forward, no merge commit.

| Post-integration check | Result |
|---|---|
| feature branch HEAD | **`cc28ddb8562563ca6eb135bba6aca3c6e8d19aa3`** — equals the validated hash exactly ✓ |
| Source/destination tree identity | `git diff fix/r251-ruby-defects feature/r2-multiecosystem-graph` = **0 lines** — trees identical ✓; both refs point at the same commit |
| Working tree | only the pre-existing `M data/.vuln_cache.json` ✓ |

## 3. Post-integration validation gates

| Gate | Result |
|---|---|
| Targeted suites (12 ecosystems + join/CycloneDX/FND-03) | **265 passed** |
| npm byte-stability | double-run sha256 `682e6cae…` — unchanged since R2.3 |
| CycloneDX / cross-format | ref-resolution + cvss tests green (in the targeted set) |
| Full regression | **5,009 passed / 27 failed / 67 skipped** (23:52) |
| Failure identities vs baseline | **27/27 identical, 0 new, 0 gone** |
| Reconciliation | 5,009 = the R2.5.1 delivery count (no test-definition changes) ✓ |
| Ruby provenance spot check | railsgoat 232 VERIFIED edges still carry child provenance (validated pre-merge; tree identity makes it carry-over) |

Logs: `audit_output/logs/r251_integration/`.

## 4. Branch state after integration

`fix/r251-ruby-defects` still exists and points at the same commit as the
feature branch (both `cc28ddb`). Its disposition (keep as a historical
pointer or delete — both refs are identical so deletion loses nothing)
is left for separate approval.

## 5. Verdict

**Integration COMPLETE and verified.** The feature branch now carries the
R2.5.1 remediation at the exact validated hash via fast-forward; all
post-integration gates pass with the failure set byte-identical to the
27-baseline. No push performed.

---

# R2_6_PROPOSAL.md
## R2.6 — Cross-Ecosystem Integration Validation · Proposal for Approval

**Status:** PROPOSAL — grounded in the approved R2.0 roadmap §R2.6
(`R2_ROADMAP.md:92-104`) and the R2.0 §9/§10 acceptance machinery. No
implementation has begun; each item below requires the user's approval
of this document.

## 1. Proposed scope

The final planned R2 phase: **cross-ecosystem integration validation** of
all twelve implemented ecosystems (npm, Yarn v1, pnpm, Poetry, uv, Maven,
Gradle, Go, Cargo, RubyGems, NuGet lock/assets, plus the membership-only
formats) against the common contract — now spanning 8 extractors, the
registry, the ecosystem-scoped join and the CycloneDX bridge.

1. **One multi-ecosystem synthetic tree** — a single scan target
   containing one lockfile per ecosystem (package-lock.json, yarn.lock,
   pnpm-lock.yaml, poetry.lock, uv.lock, dependency-tree.txt,
   gradle-dependencies.txt, go-mod-graph.txt, Cargo.lock, Gemfile.lock,
   packages.lock.json) with hand-authored cross-ecosystem expected
   graphs; verifies the registry dispatches all files in ONE walk and the
   payload merges every ecosystem without cross-contamination.
2. **Every real benchmark re-scanned** through the full scan path (not
   just direct extractor calls): railsgoat (Ruby), NodeGoat (npm + the
   pnpm-import artifact), DVAP/flask (Python), BenchmarkJava/WebGoat
   (Maven), the project's own rust/Cargo.lock (Rust), crAPI/wrongsecrets
   (Go envelopes), semantic-kernel/autogen (NuGet envelopes) — join
   tallies per ecosystem (`by_ecosystem`) verified against recorded
   baselines.
3. **Per-ecosystem join tallies** verified in `verified_edge_join` —
   every ecosystem's matched/parented/ambiguous counts asserted from the
   real-benchmark payloads.
4. **Cross-format consistency sweep** — CycloneDX/JSON/Excel/report
   counts agree for every ecosystem-bearing payload (R2.1d bridge covers
   all contract edges by construction; verified per ecosystem).
5. **Vulnerability-intelligence capability checks** (roadmap §10):
   direct-vs-transitive classification, graph depth, multiple
   introduction paths — verified as PAYLOAD CAPABILITY (what the data
   supports), explicitly NOT policy changes.
6. **Standing-gate sweep** as final R2 closure evidence: npm
   byte-stability, failure-identity diff, deterministic output,
   stable fingerprints.

## 2. Architecture

- One new scan fixture tree under a tracked tests/fixtures path (clearly
  labelled SYNTHETIC) + one parametrized test module
  (`tests/test_r26_cross_ecosystem.py`) driving registry.extract for each
  fixture and asserting contract-envelope invariants + join behavior.
- One real-benchmark re-scan script (`tools/r26_rescan_benchmarks.py`,
  R2.6 instrument, first-class in tools/) producing a per-ecosystem
  join-tally matrix; compared against recorded baselines from R2.1–R2.5.
- NO changes to extractors, contract, versions.py, join or npm engine —
  R2.6 is validation-only by design (same constraint as R2.6's roadmap
  scope). Any defect found goes to a separate remediation approval.

## 3. Evidence requirements

- Multi-ecosystem synthetic tree: hand-authored expected graphs
  (independent, per ecosystem); clearly labelled SYNTHETIC.
- Real-benchmark re-scans: the recorded R2.1–R2.5 baselines are the
  comparison authority; every delta disclosed with its cause.
- Real-vs-fixture disclosure maintained: Go graph tier and .NET lock
  tiers remain fixture-only (GAP-R2-08); Ruby/Cargo/npm/Yarn/pnpm/Python/
  Maven remain real-corpus validated.

## 4. Acceptance criteria (R2.0 §9 verbatim + standing gates)

- No fabricated verified edges; no incorrect parent-instance selection;
  deterministic output; stable fingerprints; correct PURLs; explicit
  ambiguity; correct summaries; npm regression zero; consistent
  CycloneDX/JSON.
- All ecosystem suites green; npm byte-stability unchanged; full
  regression with failure identities 27/27 identical to the established
  baseline; zero new failures; test-count reconciliation exact.
- Per-ecosystem join tallies match the recorded baselines (or every
  delta disclosed with cause).

## 5. Open items NOT in R2.6 scope (require separate approvals)

- Gradle `(n)` red-first remediation (F-1 / GAP-R2-08 closure) — remains
  a standing prerequisite for real Gradle evidence.
- F-R4-A/B/C and F-R5-1R Low hygiene batch.
- fix/r251-ruby-defects branch disposition (now integrated via FF; the
  residual branch pointer can be deleted or kept).
- Production/push decisions.

Stopping — integration delivered and recorded; R2.6 proposal delivered.
Awaiting explicit approval before any R2.6 work.
