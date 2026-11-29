# F_RG_2_IMPLEMENTATION_REPORT.md

**Task:** F-RG-2 — Gradle platform/BOM resolution remediation (proposal: `audit_output/F_RG_2_REMEDIATION_PROPOSAL.md`, the source of truth)
**Delivered:** 2026-11-16 · **Branch:** `fix/rg2-platform-selected-version` (from integrated baseline `feature/r2-multiecosystem-graph` @ `5f3243104aff76c4688b98db6182642dfb12f5ee`, verified at task start)
**Change bounds (proposal §6):** exactly `analysis/lock_graph/gradle.py` (+86/−15), `tools/oracle_gradle.py` (+39/−15), `tests/test_lock_graph_gradle.py` (+341/−15). F-RG-1 functionality untouched (pinned by test). Pre-existing dirty state preserved.
**Status: IMPLEMENTED AND VALIDATED — STOPPED FOR INDEPENDENT REVIEW. No merge, no push, no R3.**

---

## 1. Executive summary

The platform/BOM-selected version shape `group:artifact -> selectedVersion` (conflict-resolution arrow with **no requested version on the left**) no longer blanks a whole evidence source. The extractor now resolves such nodes at the printed selected version (**VERIFIED + identity-stable fingerprint**, disclosed `version_selected_by_platform`, requested version never invented); the independent oracle parses the same shape (paired — no shared-assumption gap) and no longer mis-attributes skip-orphaned children to `direct`; and per proposal §5 an unparseable **leaf** is tallied + disclosed instead of failing the file (an unparseable node **with a subtree** keeps the fatal error). Real-evidence result: **mockito-core extraction is identity-identical** to the pre-fix output (106/106); **micrometer-core extracts for the first time ever** (547 edges, 493 VERIFIED) with **0 WRONG** against the oracle and every remaining delta attributable to the explicitly out-of-scope F-RG-1 shape (23/23 unique identities).

## 2. Defect and implemented semantics (proposal §2)

**Defect (confirmed in the approved review):** `_parse_node` cut the arrow and required 3 body parts; `io.netty:netty-transport -> 4.2.20.Final` left a 2-part body → None → whole-file `EXTRACTION_ERROR` (micrometer-core: 0 edges where the oracle read 517 VERIFIED + 24 (c)).

**Implemented (extractor, `analysis/lock_graph/gradle.py`):**
- 2-part arrow body (`g:a -> selected`) → resolved node at the selected version: `version_selected_by_platform` qualifier, **no `requested_version`** (not printed, never invented — no speculative constraint-to-dependency matching).
- Trailing `(*)` on the selected side stripped on this path (`subtree_elided` qualifier) — matrix #3's platform+elision combo. The **3-part conflict path is untouched** (F-RG-1 stays open — pinned by `test_frg2_s8_conflict_marker_semantics_untouched`).
- `(n)`-marked / `-> ` empty → requested-but-unresolved (no resolved version, never promoted); `(c)`-marked → constraint disclosure. 2-part **without** arrow stays unparseable ("(n)-marked node without arrow is untouched" — no new semantics).
- Depth-1 platform nodes count as direct declarations (level-1 rule unchanged); depth≥2 platform nodes edge normally with the selected identity as parent/child (matrix #4).

**Hardening (proposal §5, included in the approved change-bounds "tallies"):** an unparseable node at depth≥1 with **no subtree** is tallied (`invalid_nodes`) and named in `limitations`; an unparseable node **with** a subtree keeps `EXTRACTION_ERROR` (children's parentage unknown ⇒ detections must never differ).

## 3. Oracle pairing (proposal §3, mandatory)

`tools/oracle_gradle.py`:
1. `parse_node` gained the same platform branch — expected **VERIFIED** at the selected version; elision marker stripped **on this path only** (the 3-part conflict path keeps its existing marker-retaining behaviour — O-RG-1 stays open with F-RG-1).
2. **Skip-orphan fix:** a `None`-parsed node now plants an `unknown` parent sentinel; children of a skipped/absent parent are excluded from expectations and **no longer counted as `direct`** (the defect that miscounted 54 subtree nodes on the real micrometer report). Project-parent and depth-1 accounting unchanged.
3. **Two-direction regenerated** (as tests AND real evidence): the oracle REJECTS a pre-fix-style empty payload naming the platform identity as MISSING (exit 1) and ACCEPTS the post-fix extraction (exit 0) — `test_frg2_s12_oracle_two_direction` + `frg2/logs/frg2_targeted_gates_stdout.txt`.

## 4. Red-first evidence (defect demonstrated before the fix)

14 tests added per proposal §4's matrix (fixtures verbatim from the preserved real reports; one fixture composes two verbatim lines at their real depths — documented in-file). Red run against pre-fix code (`frg2/logs/red_run2.txt`): **11 RED / 3 GREEN** — exactly as designed:

| Red (defect demonstrations) | Green (preservation pins) |
|---|---|
| S1 depth-1 platform selection · S2 platform BOM · S3 platform+elision combo · S4 subtree parenting · S5 qualifier disclosure · S6 fingerprint · S9/S10 oracle platform parsing · S11 oracle skip-orphan · S12 two-direction · S13 §5 leaf-tally | S7 depth-1 direct accounting (mockito lines) · S8 F-RG-1 conflict+elision PIN · S14 unparseable-with-subtree still fails |

One design correction during red phase (disclosed): S11's first fixture (`gd-bad:`) is 3-part-empty-version — which the **oracle parses** (empty version) while the extractor rejects it, so it never exercised the skip path. Corrected to a 4-part body (unparseable to both) so the skip-orphan mechanism itself is tested; red run 2 then matched prediction exactly.

## 5. Test accounting

- **35 pre-existing tests: 33 untouched, 2 updated** — `test_malformed_output_is_disclosed_not_fatal` and `test_malformed_constraint_output_is_disclosed` both pinned the old "unparseable leaf is fatal" behaviour, which proposal §5 **explicitly redefines** (leaf → disclosed tally; with-subtree → still fatal). Both test names remain apt ("disclosed / not fatal"). Their deleted lines are exactly the 2 old `EXTRACTION_ERROR` assertions + 3 comment lines.
- **14 new tests** (S1–S14). Suite result: **49/49** (`frg2/logs/green_run2.txt`).

## 6. Validation gates — ALL GREEN

| Gate (proposal §6) | Result | Evidence |
|---|---|---|
| Gradle suite 35/35 + new tests | **49/49** | `frg2/logs/green_run2.txt` |
| Oracle two-direction (real-derived fixtures) | **reject exit 1 / accept exit 0** | `test_frg2_s12`, `frg2_targeted_gates_stdout.txt` |
| mockito-core unchanged-identity | **IDENTICAL 106/106** vs the A2 pre-fix extraction; oracle side unchanged (0 WRONG / 2 MISSING = F-RG-1) | `frg2/logs/real_report_validation.txt`, `mockito_oracle_postfix.txt` |
| micrometer-core first-ever extraction | **VERIFIED_EDGES_AVAILABLE, 547 edges (493 VERIFIED, 24 unique (c) constraints)**; oracle: **0 WRONG, 0 (c)/0 (n) wrong-or-missing**, 23 MISSING (VERIFIED) = **23/23 F-RG-1-combo-attributable, 0 unexplained** | `real_report_validation.txt`, `micrometer_oracle_postfix.txt` |
| Downstream zero-leak (CDX/SPDX) | **0 gradle-derived entries both projects** (full-pipeline re-scans) | `frg2/logs/real_fullpipeline.txt` |
| W1 | **43/43** | `frg2_targeted_gates_stdout.txt` |
| npm byte-stability | **`67e638d8`** (double-run identical, 1928 = stored 1:1) | same |
| Full regression | **27 failed / 5,058 passed / 67 skipped (21:09)** — 5,044 + 14 new = **exact** | `frg2/logs/full_regression.log` |
| Failure identities | **27/27 byte-identical, `f62c7e25`** | `frg2/logs/failure_ids_norm.txt` |

## 7. Disclosures and deviations

1. **"Exact oracle agreement" on micrometer is agreement MODULO the F-RG-1 delta.** The real report contains **48 `g:a:req -> sel (*)` conflict+elision lines** (the F-RG-1 shape, collapsing to 23 unique identities after dedup). Literal exit-0 agreement is unreachable without fixing F-RG-1, which the task **explicitly prohibits**. Post-fix classification: 0 WRONG, 0 unexplained MISSING — the entire remaining gap is F-RG-1-attributable and carries the marker-contaminated tuples (O-RG-1's artifact). F-RG-1 remains the priority-2 task per the approved sequencing (§7).
2. **Nine `g:a (n)`-without-arrow leaves dropped + disclosed** on micrometer (`invalid_nodes: 9`, lines named in `limitations`) — proposal §2 "untouched" + §5 disclosure. Semantic note: these are unresolvable-configuration direct declarations where Gradle printed no version; a future task may reclassify them as tally-only direct declarations (F-RG-3-adjacent), out of scope here.
3. **Two existing tests updated** per §5's sanctioned behaviour change (§5) — the only pre-existing test edits, both assertion-level.
4. **S11 fixture corrected during red phase** (§4 — honest red-first accounting).
5. micrometer tallies for the record: 305 direct declarations, 87 (c) line occurrences → 24 unique constraint edges after dedup, 649 duplicate records dropped across configurations.

## 8. Commit

One local commit on `fix/rg2-platform-selected-version` containing exactly the three proposal-authorized files, created after all gates passed. **No merge, no fast-forward, no push, no production integration, no R3** — stopped for independent review as instructed.

## 9. Readiness

**READY FOR INDEPENDENT REVIEW.** Suggested review focus: (a) the platform-path marker stripping is scoped to the 2-part shape only (F-RG-1 pin test proves the 3-part path is unchanged); (b) the §5 leaf/subtree split and the two updated tests; (c) the oracle skip-orphan sentinel's effect on `direct` accounting (project-parent and depth-1 paths unchanged); (d) the F-RG-1-modulo agreement classification on micrometer.
