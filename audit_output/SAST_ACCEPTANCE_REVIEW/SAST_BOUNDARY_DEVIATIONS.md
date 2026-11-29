# SAST_BOUNDARY_DEVIATIONS.md — Phase C/G findings (acceptance audit)

**Classification vocabulary:** `NO_DEVIATION` · `DEVIATION_DISCLOSED__OWNER_APPROVAL_REQUIRED` · `DEVIATION_CONCEALED` (verdict-affecting).

## D-1 · V11-derived fixtures copied into the audit worktree — `DEVIATION_DISCLOSED__OWNER_APPROVAL_REQUIRED`

**What:** three read-only copies FROM the protected `R-SecOpsX_V11` tree into the P0_AUDIT worktree during campaign slice P0-4: `reports/gap_register.json` (418,030 B), `quarantine/` (56 files), `backup/` (127 `.py` legacy copies).

**Facts established (P0_AUDIT-side only; V11 not accessed by this audit):**
- All three are **gitignored** (`.gitignore:7/13/14`) → commit-inert; verified absent from every campaign commit and from the tracked tree.
- Provenance **is disclosed** in the campaign report (§2 P0-4 and the §8 boundary confirmations name the mechanism, direction, and destinations).
- The recovered tests **require** them (24 references across 5 test modules); without them the tests fail (9 unconditional) or skip (2 conditional).
- V11 was not modified by the copies (direction: FROM V11, INTO gitignored P0_AUDIT paths).

**Why it is a deviation:** the campaign plan's boundary 1 prohibited modification of V11 (satisfied) but did not authorize cross-repository **fixture sourcing**; the decision to restore the artifacts from the protected tree was an execution-time judgment, disclosed after the fact. Boundary-violation policy: a deviation is not excused by the protected repo remaining unmodified.

**Impact:** reproducibility (a fresh clone fails those 11 tests — 9 unconditionally) and provenance/licensing (the bytes originate in the Proprietary owner's other worktree; they remain inside the same owner's local trees and enter no commit, so exposure is local-only).

**Required resolution (owner decision):**
1. **Ratify** the copies as standing worktree fixtures (recorded decision), or
2. **Replace** them with independently sourced committed fixtures under `tests/fixtures/` with a provenance manifest (cltask G0.3's sanctioned alternative), or
3. Convert the 9 unconditional failure sites to registered `requires_prod_tree`-class conditional skips with reasons so fresh clones degrade honestly.

Until resolved, the 11 recovered tests must be reported as environment-conditional in every future baseline statement.

## D-2 · Reported ending HEAD stale by the closure commit — `NO_DEVIATION` (documentation discrepancy, corrected by this audit)

The campaign report says "Ending HEAD: `2603e58`"; the actual final HEAD is `b42316c` — one additional docs-only closure commit (the six mandated deliverables, +400/−0, disclosed in its own message). The 11 implementation commits are exactly as reported. Revision required: a dated erratum on the report's ending-HEAD line.

## D-3 · New-test count off by one — `NO_DEVIATION` (evidence discrepancy, corrected by this audit)

"23 new tests" claimed; **22 actual** (exact added-`def test_` count and collected delta both give 22). Revision required: erratum line in the campaign report + `SAST_TEST_RECONCILIATION.csv` row.

## D-4 · Cache mutation by full-suite runs — `NO_DEVIATION` (policy-conformant, disclosed)

The campaign's full-suite runs refreshed `data/.vuln_cache.json` (scan-driven, rule-permitted per the repository's own disclosure convention); the file was never committed. This audit did not re-run the suite. No action.

## D-5 · Items explicitly checked and found clean

- No concealed deviations found: every campaign commit's file list matches its subject; the cache never entered a commit; the stash, pre-existing dirty state, and all prior evidence were preserved.
- No test weakening: all skips are conditional on genuine absence (parked Rust core / gitignored artifacts), carry mandatory reasons, and pass an enforcement hook that fails collection on unregistered `requires_*` markers.
- No scope smuggling: the one out-of-SAST-scope artifact (self-SBOM refresh) is classified INCIDENTAL and is not counted as a feature anywhere.
- The B-1 skip-flipper and parked code were not touched; no SCA/IaC/DAST implementation exists in the diff.
