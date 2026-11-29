# R2_5_1_FINAL_REVIEW.md
## R2.5.1 Final Review — Bounded Ruby/Bundler Defect Remediation · 2026-11-14

**Review mode:** strictly read-only (`V-015`). No source/test/fixture
changes, no commits, no branches, no merges, no pushes. All evidence
independently re-derived at `cc28ddb` on `fix/r251-ruby-defects`.

---

## 1. Executive verdict

**ACCEPTED — all three fixes independently reproduced, no unintended
behavior changes, zero new regression failures against the established
baseline.** One reporting-accuracy finding (F-R5-1R, Low) is registered
against the remediation report's red-first wording. R2.6 is ready for
separate approval once the disposition of the `fix/r251-ruby-defects`
branch (merge into the feature branch) is approved.

---

## 2. Commit and repository integrity

| Item | Result |
|---|---|
| Commit | `cc28ddb8562563ca6eb135bba6aca3c6e8d19aa3`, parent `fa277047e0fbaa5f…` (R2.5b), on `fix/r251-ruby-defects` ✓ |
| Changed-file inventory | exactly 3 files: rubygems.py (+82/−13), test_lock_graph_rubygems.py (+173), oracle_rubygems.py (+14) — matches the bounded mandate |
| R2.5 preservation | `git diff fa27704 cc28ddb` touches ONLY those 3 files; nuget/pnpm/yarn/contract/versions/scanner: untouched; `fa27704` and all earlier commits unchanged |
| Branch state | `feature/r2-multiecosystem-graph` still at `fa27704` with all R2.5 commits; the tag `r1-validated-20261112` → `c350b07` intact; working tree clean except the pre-existing `data/.vuln_cache.json` |

---

## 3. Independent reproduction of the three fixes (probes at HEAD)

| Fix | Probe | Result |
|---|---|---|
| F-R5-1 | Gemfile.lock with a PLUGIN section | clean VERIFIED envelope (no KeyError); plugin child resolves with `child_source_kind=plugin` + `child_source`; membership 2 ✓ |
| F-R5-2 | GIT+GEM+PATH sections; one gem@version resolved from TWO sections | VERIFIED edge with `child_source_kind="git,registry"` (collision disclosed) ✓ |
| F-R5-3 | `= 1.14.0-x86_64-linux` against two platform variants | VERIFIED the named variant ✓; absent variant (`= 1.14.0-x86_64-darwin`) → UNRESOLVED NO_MATCHING_VERSION (no numeric fallback) ✓; range over a version family stays AMBIGUOUS ✓ (re-probed after the review's own fixture correction) |

---

## 4. RailsGoat re-verification and provenance inspection

`tools/oracle_rubygems.py` re-run on the real lockfile: **PASS**.
Independent inspection of the extracted edges:

- Confidence: **232 VERIFIED / 10 AMBIGUOUS / 4 UNRESOLVED — unchanged
  from the pre-fix run** (246 identities, no invention, no loss).
- Pre/post identity+confidence sets: **exactly equal** (246 = 246) — the
  remediation changed provenance only.
- Child provenance: **all 232 VERIFIED edges carry `child_source_kind`
  (232 × `registry`)**; the 10 AMBIGUOUS + 4 UNRESOLVED edges carry none
  (correct — no resolved child instance to attribute).
- Parent-side qualifiers: **zero changes** vs pre-fix.
- Schema shape: no new top-level edge keys (child provenance lives inside
  `qualifiers`, preserving the contract envelope).

---

## 5. Test-accounting reconciliation (mandated item 5)

Empirical reproduction: the `cc28ddb` test file was run against the
PRE-FIX extractor (`fa27704` checked out in a temporary worktree, test
file copied in, worktree removed afterwards).

**7 test definitions were ADDED; 6 FAILED pre-fix; 1 passed pre-fix:**

| # | Test (exact name) | Pre-fix result |
|---|---|---|
| 1 | `test_plugin_section_does_not_crash_and_discloses_provenance` | **FAILED** (KeyError: PLUGIN) |
| 2 | `test_cross_section_child_provenance_retained` | **FAILED** (no child qualifiers) |
| 3 | `test_cross_section_version_collision_discloses_both_kinds` | **FAILED** |
| 4 | `test_exact_platform_constraint_resolves_verbatim` | **FAILED** (AMBIGUOUS instead) |
| 5 | `test_exact_platform_constraint_absent_variant_unresolved` | **FAILED** (numeric fallback matched a sibling) |
| 6 | `test_exact_platform_child_provenance_precise` | **FAILED** |
| 7 | `test_range_constraint_platform_family_stays_ambiguous` | **PASSED** — a preservation test; it cannot be red pre-fix without breaking the behavior it preserves |

**F-R5-1R (Low, reporting accuracy):** the remediation report §2 states
"Seven regression tests were written BEFORE the fix and failed at
fa27704" — the empirical count is **six failed, one passed** (the
preservation test). The commit message says "7 red-first regression
tests" (count of defs, defensible) but the report sentence overclaims
the red count by one. Logged here; no behavior impact.

**Preservation evidence:** the 21 pre-existing Ruby tests all PASS at
`fa27704` (temp-worktree run) and at `cc28ddb` — unaffected lockfile
behavior unchanged.

---

## 6. Test and regression evidence

| Check | Result (this review) |
|---|---|
| Targeted suites (12 ecosystems + join/CycloneDX/FND-03) | 265 passed |
| npm byte-stability | double-run sha256 `682e6cae…` — identical to the R2.3-era hash |
| FND-03 span compliance on the modified module | `rubygems.py` — zero bare-int slice hits |
| Full regression (independent re-run, 21:43) | 5,008 passed / **28 failed** / 67 skipped |
| **The 28th failure** | `test_privacy_single_engine.py::test_exactly_one_definition_in_the_tree` — **a review-environment artifact, not a code regression**: the review's temporary worktree had been created at a literal `%TEMP%/r251_pre` path INSIDE the repo tree; the tree-scanning privacy test found the worktree's duplicate `analysis/privacy_data_exposure_engine.py`. After removing the residue, the test **passes (re-verified green)** and the true post-remediation failure set is the delivery run's set |
| Failure identities vs baseline (after artifact cleanup) | **27/27 identical, 0 new, 0 gone** — confirmed by BOTH the delivery run (`audit_output/logs/r251/`) and this review's reproduction minus the self-inflicted artifact |
| Reconciliation | 5,002 + 7 new defs = 5,009 (delivery run) — exact |

Review-process note (logged, not a code finding): temp worktrees used for
clean-checkout evidence must live OUTSIDE the scanned repo tree — the
literal `%TEMP%` path placement polluted exactly one tree-scanning test
and was cleaned immediately.

---

## 7. Unintended-behavior-change sweep

- `git diff fa27704 cc28ddb`: only rubygems.py / ruby tests / ruby
  oracle. NuGet, Yarn, pnpm, Poetry, uv, Maven, Gradle, Go, Cargo,
  contract, versions, npm engine, scanner: untouched.
- Ruby behavior for UNAFFECTED lockfiles: the 21 preserved tests pass at
  both `fa27704` and `cc28ddb`; the railsgoat identity/confidence set is
  byte-equal pre/post; the range-constraint AMBIGUOUS behavior preserved
  (re-probed).
- No guessed relationships: the verbatim route requires an exact `= X`
  constraint; a missing variant is UNRESOLVED (negative test pins the
  no-fallback rule); AMBIGUOUS never emits a fingerprint; parent-side
  qualifiers unchanged.
- No silent drops: every walked line that fails a pattern increments
  `invalid_records` (probed); empty-version specs are rejected and
  disclosed (probed in the R2.5 review).

---

## 8. Outstanding limitations

All standing limitations remain registered and unchanged: Gradle `(n)`
F-1 (red-first prerequisite, GAP-R2-08); pnpm project-committed
real-world benchmark NOT_ESTABLISHED; Go native graph evidence
NOT_GENERATABLE; Rust cargo metadata NOT_GENERATABLE; R2.4 Low findings
F-R4-A/B/C; .NET lock tiers fixture-validated only; csproj dispatch;
F-R5-4/F-R5-5 Info items (BUNDLED WITH tally, nested-constraint
heuristic) — not in the R2.5.1 mandate, still open.

---

## 9. Acceptance verdict

**R2.5.1 ACCEPTED.** All three mandated fixes are independently
reproduced, the real-corpus results are provenance-only enriched with
identity/confidence byte-equality, the failure set is the 27-baseline
after the review-environment artifact was cleaned, and the single
reporting-accuracy item (F-R5-1R) is logged.

**R2.6 is ready for separate approval**, contingent on the user's
decision on the `fix/r251-ruby-defects` branch disposition (merge into
`feature/r2-multiecosystem-graph` — a separate approval). R2.6 itself has
not been started.

---

### Summary (≤10 bullets)

- Integrity: `cc28ddb8…` on `fix/r251-ruby-defects` from `fa27704`; 3-file inventory exact; R2.5 commits and the feature branch untouched.
- All three fixes independently reproduced by probe: PLUGIN clean envelope, cross-section child provenance (incl. multi-section collision disclosure), verbatim platform matching with no numeric fallback.
- Railsgoat re-verified: oracle PASS; 232 VERIFIED edges ALL carry child provenance; identity+confidence sets byte-equal pre/post; parent-side qualifiers unchanged; AMBIGUOUS/UNRESOLVED carry none (correct).
- Test-accounting reconciled empirically: 7 defs added, **6 failed pre-fix** (exact names listed), 1 preservation test passed by design — the delivery report's "seven failed" wording overclaims by one (F-R5-1R, Low).
- The review's own full-regression reproduction surfaced a 28th failure — root-caused to the review's temp worktree polluting a tree-scanning test; cleaned, re-verified green; NOT a code regression.
- True post-remediation failure set: the 27-baseline, identical in both the delivery run and this review (post-cleanup).
- npm byte-stability, FND-03, CycloneDX, join, determinism: all green.
- Unintended-change sweep: only the 3 in-scope files; preservation tests pass at both commits; no guessed relationships; no silent drops.
- Standing limitations unchanged (Gradle `(n)`, pnpm/Go/Rust evidence tiers, R2.4 Lows, .NET lock tiers, csproj dispatch, F-R5-4/5 Info).
- **Verdict: R2.5.1 ACCEPTED — R2.6 ready for separate approval** (branch disposition of `fix/r251-ruby-defects` requires its own approval). Stopping; awaiting approval.

Report: `audit_output/R2_5_1_FINAL_REVIEW.md`. Stopping — strictly read-only, awaiting approval.
