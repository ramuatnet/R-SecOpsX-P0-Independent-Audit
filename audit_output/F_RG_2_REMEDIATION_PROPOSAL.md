# F-RG-2 Remediation Proposal — platform-selected version shape (`group:artifact -> selectedVersion`)

**Prepared by:** independent review task (2026-11-15) · **Status: PROPOSAL ONLY — NOT IMPLEMENTED, NOT AUTHORIZED**
**Priority: 1 (per review direction)** — whole-file rejection discards hundreds of otherwise parseable dependency edges.
**Basis:** `REAL_GRADLE_INDEPENDENT_REVIEW.md` finding F-RG-2 (confirmed by reproduction); evidence `audit_output/real_gradle/logs/shape_analysis.txt`, `fr3_review/logs/rg_repro.txt`, `fr3_review/logs/rg_verify2.txt`.

---

## 1. Defect statement (confirmed)

Real Gradle 9.x reports print a **platform/BOM-selected version** as:

```
+--- io.netty:netty-transport -> 4.2.20.Final
+--- org.jetbrains.kotlin:kotlin-bom -> 2.4.21
|    +--- org.jetbrains.kotlin:kotlin-stdlib-jdk8 -> 2.4.21 (*)
```

— a conflict-resolution arrow with **no requested version on the left**. In `analysis/lock_graph/gradle.py::_parse_node`, the arrow cut leaves a 2-part body (`group:artifact`), `parts != 3` → the node returns None → the extractor fails the **entire file** with `EXTRACTION_ERROR` (`unparseable gradle node: 'io.netty:netty-transport -> 4.2.20.Final'`).

**Measured impact (real sample):** micrometer-core (1,710-line report) yields **0 edges**; the independent oracle validates **517 VERIFIED + 24 (c)** identities from the same file. Additional lost evidence: **25 no-left-version identities** themselves and **54 skip-orphaned subtree nodes** (see §3).

## 2. Semantics definition (proposed)

`group:artifact -> selectedVersion` (no left version) appears only in **resolved** trees: Gradle prints `->` solely from resolution results, and the selected version's subtree expands below the node in the real report (`io.netty:netty-transport -> 4.2.20.Final` is followed by netty modules at 4.2.20.Final). Therefore:

- The node **is resolved** at the printed selected version → **VERIFIED** with identity-stable fingerprint (the common contract).
- The requested version is **not printed** — disclose `requested_version` as absent via a new qualifier `version_selected_by_platform` (truthful, no invention: the platform that selected it is not printed by `dependencies` and must not be guessed — no speculative constraint-to-dependency matching, per cztask §A2).
- An `(n)` after the arrow (`-> ` empty) keeps the existing requested-but-unresolved semantics. An `(n)`-marked node without arrow is untouched.
- Unknown trailing markers on the selected side (anything except `(*)`/`(n)`) remain strict-unparseable (fail the node, not the whole file — see §5 hardening).

## 3. Oracle pairing (mandatory — O-RG-adjacent)

The oracle (`tools/oracle_gradle.py::parse_node`) currently **silently skips** the same shape (2-part body → None) — verified: 25/25 such lines skipped, `parsed=0` — and the skip **orphans 54 subtree nodes**, which the oracle's depth-model then miscounts as direct declarations. The remediation must:

1. Add the same no-left-version parsing to the oracle (expected **VERIFIED** at the selected version).
2. Fix the skip-orphan misattribution (a skipped/None parent must not re-attribute children to `direct`).
3. Regenerate the two-direction proof: oracle must REJECT the pre-fix extractor payload for a no-left-version fixture (exit 1: MISSING (VERIFIED) for the platform identities) and ACCEPT the post-fix payload (exit 0).

Without the pairing, a post-fix extractor emitting VERIFIED for these identities would compare against an oracle that never expected them — repeating the R2.6.2 shared-assumption failure in reverse.

## 4. Red-first test matrix (proposed, `tests/test_lock_graph_gradle.py`)

All fixtures derived verbatim from the preserved real reports (no invented shapes):

| # | Scenario | Fixture (from) | Red pre-fix |
|---|---|---|---|
| 1 | depth-1 platform selection | `+--- io.netty:netty-transport -> 4.2.20.Final` (micrometer:223) | YES (EXTRACTION_ERROR) |
| 2 | platform BOM node | `+--- org.jetbrains.kotlin:kotlin-bom -> 2.4.21` (micrometer:313) | YES |
| 3 | platform + elision combo | `+--- org.jetbrains.kotlin:kotlin-stdlib-jdk8 -> 2.4.21 (*)` (micrometer:321) | YES |
| 4 | subtree parenting under a platform node | netty-transport block (micrometer:223ff) — children at depth≥2 must parent to the platform node | YES (orphan/EXTRACTION_ERROR) |
| 5 | `version_selected_by_platform` qualifier present, no `requested_version` | as 1–3 | YES |
| 6 | fingerprint minted (VERIFIED identity-stable) | as 1–3 | YES |
| 7 | direct-declaration accounting unchanged for depth-1 | mockito regression lines | no (preservation) |
| 8 | existing `(c)`/`(n)`/`(*)`/conflict semantics unchanged | R2.6.1/R2.6.2 fixtures | no (preservation) |

End-to-end acceptance: the real micrometer-core report scans to `graph_status=VERIFIED_EDGES_AVAILABLE` with **no** `EXTRACTION_ERROR`; the real mockito-core report stays at 103 VERIFIED (101 + the 2 F-RG-1 edges if F-RG-1 lands first — see §7 ordering).

## 5. Hardening recommendation (bounded, same task)

`_parse_node` returning None currently fails the whole file. Once the two known shapes are handled, **any future unknown shape still blanks an entire real evidence source**. Proposed: keep per-node strictness, but an unparseable node at depth≥1 records a limitation naming the line and is **tallied (`invalid_nodes`)** instead of failing the file — while an unparseable node that leaves its subtree unparsable keeps failing (structure unknown ⇒ detections must never differ). This converts catastrophic data loss into disclosed per-node loss. If the reviewer of this proposal prefers the strict status quo, the core shape fix still stands alone.

## 6. Change bounds and gates

- **Files:** `analysis/lock_graph/gradle.py` (+ `_parse_node` shape branch, qualifier, tallies), `tools/oracle_gradle.py` (parsing + orphan fix), `tests/test_lock_graph_gradle.py` (red-first matrix). No other file.
- **Branch:** `fix/rg2-platform-selected-version` from the then-current integrated baseline; single implementation commit after all gates pass; no merge/push without separate approval.
- **Gates:** gradle suite 35/35 + new tests; oracle two-direction on real-derived fixtures; full-pipeline re-scan of both preserved real reports (mockito-core unchanged-identity reconciliation, micrometer-core first-ever successful extraction with exact oracle agreement); downstream zero-leak (CDX/SPDX); full regression identities byte-identical (`f62c7e25`); npm byte-stability `67e638d8`; W1 43/43.
- **Rollback:** single `git revert`; no format/data migration.
- **Risks:** qualifier vocabulary addition (consumers of `qualifiers` must tolerate the new key — disclose in the payload contract); platform-selected VERIFIED edges raise micrometer-core's VERIFIED count from 0 to oracle-agreement level (intended correction, disclosed); Windows/GIL none (pure parsing).

## 7. Sequencing

Execute **before F-RG-1** (per review prioritization). F-RG-2's parsing introduces the shared "strip trailing markers from the selected side" helper that F-RG-1 generalizes; implementing F-RG-2 first gives F-RG-1 a smaller diff. Alternatively a single combined branch is feasible but breaks the bounded-commit precedent — two separate branches, F-RG-2 → F-RG-1, is recommended.

---

**This proposal does NOT authorize implementation.** A separate explicit authorization (R2.6.3-class) is required, per the standing approval boundaries.
