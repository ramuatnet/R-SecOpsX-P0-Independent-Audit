# F_RG_1_IMPLEMENTATION_REPORT.md

**Task:** F-RG-1 — Gradle conflict+elision combo (`group:artifact:requested -> selected (*)`) remediation
**Authorized:** explicitly, per the approved proposal `audit_output/F_RG_1_REMEDIATION_PROPOSAL.md` (source of truth) + the readiness package `F_RG_1_OVERNIGHT_READINESS_REPORT.md`
**Delivered:** 2026-11-17 · **Branch:** `fix/rg1-gradle-conflict-elision` (from the verified feature HEAD `3fbc317dfbef917ca7205059f81bbbe33936a744`; the authorization's branch name — the proposal's `fix/rg1-conflict-elision-marker` discrepancy disclosed and resolved in favor of the authorization)
**Commit:** **`20542e319e4c102163ecb04cc30ca258cf33bc82`** — exactly the 3 proposal-authorized files, +447/−17 (analysis/lock_graph/gradle.py 39, tools/oracle_gradle.py 21, tests/test_lock_graph_gradle.py 404). F-RG-2 platform path untouched (zero diff lines in the 2-part branches of both files). Pre-existing dirty state preserved (the `data/.vuln_cache.json` churn is NOT part of the commit).
**Status: IMPLEMENTED AND VALIDATED — STOPPED FOR INDEPENDENT REVIEW. No integration, no push.**

---

## 1. Executive summary

The conflict+elision combo `com.google.guava:guava:32.1.3-jre -> 33.4.0-jre (*)` now resolves at the **CLEAN selected version**: VERIFIED with `conflict_resolved` + `subtree_elided` qualifiers and an identity-stable fingerprint — the requested version travels as a qualifier and is never invented. The independent oracle's paired O-RG-1 artifact is corrected in the same commit (it expected the marker-carrying tuple pre-fix), with no shared code. Real-evidence result: **mockito-core reconciles EXACTLY (103 VERIFIED = 101 + 2, 0 WRONG / 0 MISSING)** and **micrometer-core reaches exact oracle agreement for the first time (516 VERIFIED = 493 + 23, oracle exit 0, 0 wrong/missing in every class)** — the standing "agreement MODULO F-RG-1" limitation is **CLOSED**.

## 2. Defect and implemented semantics (proposal §2)

**Defect (confirmed at the red run):** `_parse_node`'s conflict path captured the selected version INCLUDING the trailing `(*)`; the PURL authority cannot resolve `33.4.0-jre (*)`, so `build_edge` downgraded the edge to UNRESOLVED with an empty resolution status and no fingerprint. The oracle (O-RG-1) kept the marker in its expected identity, so both sides were wrong together without a count effect.

**Implemented (extractor, `analysis/lock_graph/gradle.py` conflict branch):**
- Trailing `(*)` on the SELECTED side stripped from the resolved identity; `subtree_elided` disclosed via the node's star flag (the left-side star handling is unchanged — matrix #4 pin).
- Classify on the clean version: non-empty ⇒ VERIFIED (`conflict_resolved` present, requested_version disclosed, never invented).
- `-> (*)` (marker with no version): nothing resolved was printed ⇒ requested-but-unresolved (`GRADLE_VERSION_NOT_RESOLVED`, requested_version disclosed, never promoted) — proposal §2.2.
- Any OTHER trailing parenthesised marker after the arrow ⇒ strict-unparseable (None) per §2.5, with the F-RG-2 §5 node/file policy (leaf → `invalid_nodes` tally + named limitation; with-subtree → EXTRACTION_ERROR). Pre-fix this shape accidentally produced a contaminated UNRESOLVED edge; **zero real occurrences** (the F-RG-2 review's 1,710/1,710 micrometer line accounting has no such class) — behavior is now defined, not accidental.
- Trailing `(n)`/`(c)` after the arrow were ALREADY consumed by the pre-arrow end-of-body marker loop (established behavior, unchanged — verified by trace and preserved tests).

**Oracle pairing (`tools/oracle_gradle.py`, 3-part path only):** same semantics derived in the oracle's own code (no extractor import; the platform branch keeps its own existing strip — zero diff there). Expected identities are the CLEAN selected versions; cleaned-empty ⇒ not_resolved; unknown marker ⇒ unparseable.

**Module docstrings updated** in both files (the `(*)` bullet now states the both-sides semantics and the F-RG-1 remediation).

## 3. Red-first evidence (defect demonstrated before the fix)

Red run at the pre-fix state (`frg1/logs/red_run.txt`): **8 failed / 52 passed — exactly as designed:**

| RED (defect demonstrations) | GREEN (preservation pins) |
|---|---|
| s8-rewritten (the former untouched-defect pin now asserts the remediated semantics), M1 (`\---` combo → clean VERIFIED), M2 (`auto-common` occurrence), M3 (oracle parses clean), M3b (genuine two-direction), M7 (full mockito 103), M9 (unknown marker strict-unparseable), M10 (`-> (*)` not_resolved) | M4 (left-side marker depth-1 direct), M5 (plain conflict), M6 (plain elision), M8 (F-RG-2 platform + (c)/(n) compat) |

## 4. Test accounting

- **11 new tests** (M1–M10 incl. M3b; the proposal's 7-row matrix is implemented 1:1, M8 is the authorization-mandated F-RG-2/(c)/(n) compatibility pin, M9/M10 pin the §2.5/§2.2 semantics definitions).
- **1 sanctioned rewrite:** `test_frg2_s8_conflict_marker_semantics_untouched` → `test_frg2_s8_conflict_combo_frg1_semantics` (the former pin pinned the defect state while F-RG-1 was out of scope; the rewrite IS the sanctioning change this authorization makes).
- Suite: 49 → **60** (60 defs verified by count; 11 deleted lines = the old s8 body).
- **Green-phase test-side correction (disclosed):** M9's envelope assertion corrected to `!= EXTRACTION_ERROR` — the leaf-dropped fixture honestly answers `NO_VERIFIED_EDGES` (matching the `test_malformed_constraint_output_is_disclosed` convention). Behavior code unchanged by this correction.

## 5. Genuine two-direction proof

The oracle comparison uses the **ACTUAL pre-fix extractor output, not a strawman**:
- Captured at the red phase on the pre-fix code (`frg1/logs/combo_prefix_edges.json`, byte-embedded in m3b): both combo edges UNRESOLVED with `child_version: "33.4.0-jre (*)"`, empty resolution_status, no fingerprint.
- Unit (m3b): corrected oracle REJECTS it (exit 1, `MISSING (VERIFIED)` naming the clean guava identities); the post-fix extraction is ACCEPTED (exit 0, PASS).
- Real level: the FULL 106-edge pre-fix mockito payload (`frg1/logs/mockito_prefix_edges.json`) is REJECTED exit 1 (MISSING 2 — the clean identities); the post-fix payload ACCEPTED exit 0 (`real_two_direction.txt`).
- Stored probe pair (established gate): reject exit 1 / accept exit 0 unchanged.

## 6. Validation gates — ALL GREEN

| Gate (proposal §4 + authorization) | Result | Evidence (`frg1/logs/`) |
|---|---|---|
| Gradle suite + new matrix | **60/60** | `green_run.txt` |
| ReDoS module | **25/25** | `redos_module.txt` |
| Oracle two-direction | **reject exit 1 / accept exit 0** (probe pair + genuine pre-fix payload, unit + real) | `real_two_direction.txt`, `gates_driver_stdout.txt` |
| mockito exact reconciliation | **103 VERIFIED (101 + 2 combo, clean), 0 WRONG / 0 MISSING, oracle exit 0** | `real_report_stdout.txt`, `mockito_oracle.txt` |
| micrometer first exact agreement | **516 VERIFIED (493 + 23), oracle exit 0 PASS — 0 wrong/missing ALL classes, 0 constraint-confidence mismatches; unresolved 54→31 (remaining = (c)/project-parent disclosures)** | `real_report_stdout.txt`, `micrometer_oracle.txt` |
| Downstream full-pipeline zero-leak | both scans exit 0; **CDX gradle 0 / SPDX gradle 0 both**; join npm-only (edges_seen 103/516, matched 0) | `real_fullpipeline.txt` |
| W1 | **43/43** | `gates_driver_stdout.txt` |
| npm byte-stability | **`67e638d8` byte-exact** (double-run identical, dedup 1928 == stored, fingerprints 1:1, content identical modulo source path) | `gates_driver_stdout.txt` |
| Full regression | **27 failed / 5,069 passed / 67 skipped (20:33)** — 5,058 + 11 = exact | `full_regression.log` |
| Failure identities | **27/27, sha256 `f62c7e25`, byte-identical to the stored baseline** | `failure_ids_norm.txt` |
| Scope | exactly 3 authorized files in the commit; dirty state preserved byte-identical | `git show --stat 20542e3` |

## 7. Disclosures and deviations

1. **s8 rewrite sanctioned** by the authorization (the former pin pinned the defect state); rename + rewrite disclosed in the test docstring and the decision ledger.
2. **M9 behavior change** on a zero-real-occurrence shape (§2.5): unknown marker after the arrow moved from accidental contaminated-UNRESOLVED edge to strict-unparseable (leaf tallied / with-subtree fatal). Pre-fix vs post-fix behavior both disclosed; the oracle mirrors.
3. **M9 green-phase test correction** (status assertion) — test-side only, disclosed above.
4. **Branch-name discrepancy** resolved to the authorization's `fix/rg1-gradle-conflict-elision` (proposal said `fix/rg1-conflict-elision-marker`).
5. **Commit subject** uses ASCII "section-2.5" (the F-RG2-R3 "§" mangling lesson).
6. micrometer's per-configuration combo lines (6 occurrences → 23 unique identities after dedup) are now VERIFIED — the oracle's `direct declarations counted: 320` and every other tally is unchanged except verified 493→516 / unresolved 54→31, exactly the remediated delta.

## 8. Readiness

**READY FOR INDEPENDENT REVIEW** — packet: `frg1/REVIEW_PACKAGE.md`. Suggested review focus: (a) the selected-side strip is scoped to the 3-part conflict branch (platform branches carry zero diff); (b) the §2.5 strict-unparseable change and its pairing; (c) the genuine two-direction (the payload is the actual pre-fix output); (d) the micrometer exact-agreement claim (verify exit 0 and the 516 = 493+23 accounting); (e) the s8 rewrite sanction.

**No integration, no push, no production, no R3 — stopped for review as instructed.**
