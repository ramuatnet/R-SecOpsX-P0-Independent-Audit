# R2.6.2 — Gradle Constraint Semantics Remediation · IMPLEMENTATION REPORT

**Date:** 2026-11-15 · **Branch:** `fix/r262-gradle-constraint-semantics` @ **`04e4bdea6894b96f05249d49736b76b26cb31560`** (single bounded commit, parent `6dc55661daa8eaf69365076ea1d9ddd7a3e8bed7`; **NOT merged** — integration requires separate approval)
**Status: `ACCEPTED_WITH_DISCLOSED_LIMITATIONS`** (real-corpus Gradle evidence remains deferred; `REAL_GRADLE_EVIDENCE_NOT_ESTABLISHED` stands).

---

## 1. Root cause and correction

**Root cause (F-R1, from `R2_6_1_FINAL_REVIEW.md`):** `_parse_node()` in
`analysis/lock_graph/gradle.py` treated `(c)` entries as fully resolved
dependency nodes (the R2.6.1 update added only a `constraint_selected`
qualifier while keeping the classification). Gradle's userguide: a `(c)`
entry is "**a dependency constraint, not a dependency** … look for the
matching dependency elsewhere in the tree" — the printed version is the
constraint's requirement, never evidence of an in-use dependency.

**Correction (all inside `gradle.py`):** a `(c)` node now carries **no
resolved version** — the constraint's version travels as
`constraint_version` (child side) / `parent_constraint_version` (parent
side) qualifiers — so the shared contract's own downgrade rule classifies
touching edges **UNRESOLVED with `GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY`**,
with **no fingerprint** (fingerprints exist only for VERIFIED identities).
Depth-1 constraint lines are tallied (`constraint_entries`) instead of
inflating `direct_declarations`. `(n)` precedence preserved (both markers →
`(n)` status, constraint version still disclosed). **No tree matching**
implemented (deferred behind real evidence, per the proposal).

| Before (6dc5566) | After (04e4bde) |
|---|---|
| `gd-parent@1.0.0 → gd-constrained@2.0.0 (c)` → **VERIFIED + fingerprint** | same input → **UNRESOLVED**, `child_version=""`, `constraint_version=2.0.0`, `GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY`, no fingerprint |
| `(c)` as parent → children VERIFIED from the constraint | children → UNRESOLVED with `parent_constraint_version` |
| depth-1 `(c)` → counted in `direct_declarations` | counted in `constraint_entries` |
| constraint edges serialized into CycloneDX/SPDX | **zero** constraint-derived entries downstream |

## 2. Red-first evidence (honest accounting)

15 new tests added to `tests/test_lock_graph_gradle.py` (35 total).

**Pre-fix run (at `6dc5566`, before any extractor change):
`14 failed / 21 passed`.** All 14 semantic tests were red; the single
passing new test is `test_malformed_constraint_output_is_disclosed` — a
preservation test whose path (malformed → `EXTRACTION_ERROR`) was already
correct, exactly as disclosed in the proposal ("do not claim every new
test was red"). The 20 pre-existing tests also passed pre-fix.

**Post-fix: 35 passed / 0 failed** — including the **disclosed rewrite**
of the R2.6.1-era test `test_c_marker_constraint_selected_is_resolved_and_
disclosed` (renamed `test_c_marker_constraint_entry_is_disclosed_not_
verified`), which had pinned the per-docs-wrong VERIFIED classification.

## 3. All 12 proposal scenarios — results

| # | Scenario (proposal §4) | Test(s) | Pre-fix | Post-fix |
|---|---|---|---|---|
| 1 | Constraint-only entry | `test_constraint_only_entry_is_unresolved_not_verified` (+never-promoted +no-fingerprint) | **FAIL ×3** | PASS |
| 2 | Constraint + matching resolved dependency | `test_constraint_plus_matching_resolved_dependency` | **FAIL** | PASS |
| 3 | Constraint + unrelated same module name | `test_constraint_plus_unrelated_same_module_name` | **FAIL** | PASS |
| 4 | Constraint + different resolved version | `test_constraint_plus_different_resolved_version` | **FAIL** | PASS |
| 5 | Multiple matching candidates | `test_multiple_resolved_candidates_with_constraint` | **FAIL** | PASS |
| 6 | Parent-side constraint | `test_parent_side_constraint_is_unresolved` | **FAIL** | PASS |
| 7 | Child-side constraint | `test_child_side_constraint_under_parent` | **FAIL** | PASS |
| 8 | Different configuration contexts | `test_constraint_under_different_configurations_dedupes` | **FAIL** | PASS |
| 9 | Constraint combined with `(n)` | `test_constraint_combined_with_n_marker` | **FAIL** | PASS |
| 10 | Malformed constraint output | `test_malformed_constraint_output_is_disclosed` | pass (preservation) | PASS |
| 11 | Repeated constraint entries | `test_repeated_constraint_entries_tallied` | **FAIL** | PASS |
| 12 | Downstream export behavior | full-pipeline probe (§5) + no-fingerprint tests | **FAIL** (probe would have serialized) | zero leak |

Fixture-authoring notes (honest): the unrelated-same-name fixture
originally used a 4-colon-part module (`org.gradle.test:other:common`) —
genuinely unparseable, corrected to `org.other:common` (test-fixture bug,
not a code bug); the depth-1 test initially asserted an edge that cannot
exist (depth-1 lines are never edged — disclosure is the tally), corrected
to assert tally-only. Both corrections are to NEW tests during authoring,
not to historical assertions.

## 4. Oracle independence (two-direction proof, both reproduced this session)

`tools/oracle_gradle.py` rewritten: independent `(c)` semantics derived
from the Gradle userguide (no extractor import — verified: imports are
json/re/sys/pathlib only); **three-way expected sets** (VERIFIED /
`(n)`-UNRESOLVED / `(c)`-UNRESOLVED), constraint confidence-mismatch
counter ((c) identity emitted VERIFIED = the F-R1 defect), constraint
WRONG/MISSING comparison, and a constraint fingerprint-violation counter.

| Direction | Command | Result |
|---|---|---|
| **REJECT pre-remediation** | `python -I tools/oracle_gradle.py r26_2/logs/phase1_constraint_probe.txt r26_2/logs/phase1_constraint_probe_edges.json` | **exit 1** — WRONG (VERIFIED) 1 + **constraint confidence mismatch = 1** (`phase4_oracle_reject_prefix.txt`) |
| **REJECT pre-remediation (R2.6.1-era fixture)** | same command against `r26_1/oracle_fixtures/comprehensive*` (pre-fix edges) | **exit 1**, constraint mismatch = 1 (`phase4_oracle_reject_r261_comprehensive.txt`) |
| **ACCEPT remediated** | probe fixture re-extracted post-fix | **exit 0** — 0 wrong/missing on all three classes, 0 fingerprint violations, 0 mismatches (`phase4_oracle_accept_postfix.txt`) |
| **ACCEPT remediated (comprehensive)** | comprehensive fixture re-extracted post-fix | **exit 0** (`phase4_oracle_accept_comprehensive.txt`) |

A passing extractor-vs-oracle comparison alone is demonstrably NOT a
shared-assumption artifact: the same oracle rejects the pre-fix payloads.

## 5. Downstream export evidence (Phase 5, full pipeline)

`python main.py audit_output/r26_2/probe_tree --output-dir
…/scan_probe_c --no-pdf` (exit 0; `phase5_probe_scan.log`):

- Constraint edge in payload: `gd-parent@1.0.0 → gd-constrained@∅ |
  UNRESOLVED | GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY | no fingerprint`,
  qualifiers `[configuration, constraint_version, requested_version]` —
  **evidence retained, not discarded** (tally is envelope-level, consistent
  with all other gradle tallies).
- Resolved edge stays VERIFIED + fingerprint (`gd-real → gd-dep@4.0.0`) —
  actual resolved dependencies remain fully eligible.
- **CycloneDX: 0 gradle dependency entries; SPDX: 0 gradle
  relationships** — zero constraint-derived leakage.
- Join: no maven SBOM records in the probe tree (membership tier, by
  design) → no join promotion possible; the join's VERIFIED-only index
  structurally excludes the constraint edge.

## 6. Regression validation (Phase 6)

| Gate | Result |
|---|---|
| Gradle targeted tests | **35/35** |
| Independent oracle | two-direction proof (§4) |
| R2.6.1 `(n)` regression tests | all green (inside the 35: `test_n_marker_*` unchanged and passing) |
| Downstream VERIFIED-only tests | ref-resolution + CVSS/CDX/SPDX suites green inside the full run |
| W1 expected-graph comparison | fresh re-scan (`phase6_w1_rescan.log`): **43/43 correct, 0 wrong/missing/invented** — unchanged (fixture is `(c)`-free) |
| npm byte-stability | double-run identical; **canonical vs stored artifact `67e638d8`** ✓ |
| Determinism / fingerprints | gradle double-run identical; VERIFIED fingerprints unique; non-VERIFIED mint none |
| Full regression | **27 failed / 5,032 passed / 67 skipped (19:06)** — 5,017 + 15 new defs = **5,032 exact** |
| Failure identities | normalized diff vs baseline **EMPTY — 27/27 byte-identical** (`phase6_failure_ids_norm.txt`, sha256 head `f62c7e25`) — 0 new, 0 disappeared |

## 7. Commit and branch details

| Item | Value |
|---|---|
| Branch | `fix/r262-gradle-constraint-semantics` (from `6dc5566…`) |
| Commit | **`04e4bdea6894b96f05249d49736b76b26cb31560`** (single bounded commit; not squashed; R2.6.1 history intact) |
| Changed files | exactly the 3 authorized: `analysis/lock_graph/gradle.py` (+61±), `tests/test_lock_graph_gradle.py` (+286±), `tools/oracle_gradle.py` (+59±); +374/−32 |
| Not merged | `feature/r2-multiecosystem-graph` remains at `6dc5566…` — integration requires separate approval |
| Worktree | runtime cache + untracked preserved throughout |

## 8. Remaining limitations

1. `REAL_GRADLE_EVIDENCE_NOT_ESTABLISHED` — no Gradle CLI/distribution;
   wrapper download remains approval-gated. Synthetic + oracle validation
   only; no real-world Gradle claim.
2. No constraint→dependency tree matching (deferred per proposal —
   requires real samples to validate print format and match rules).
3. Constraint reason sub-lines (if real output carries them under `(c)`
   entries) are an open format question (would hit the disclosed
   `EXTRACTION_ERROR` path until a real sample proves the format).
4. `constraint_entries` tally is extraction-envelope-level (consistent
   with all other gradle tallies; the merged payload carries the
   disclosure edges themselves).

**Stopping on `fix/r262-gradle-constraint-semantics` @ `04e4bde`. Integration into the R2 feature branch, push, production integration and R3 all await separate explicit approval.**
