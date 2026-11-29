# FRG_2_INDEPENDENT_REVIEW.md

**Independent review of the F-RG-2 Gradle platform/BOM remediation — 2026-11-16 · read-only**
**Subject:** commit **`3fbc317dfbef917ca7205059f81bbbe33936a744`** on `fix/rg2-platform-selected-version` (parent **`5f3243104aff76c4688b98db6182642dfb12f5ee`**), `audit_output/F_RG_2_IMPLEMENTATION_REPORT.md`, `audit_output/frg2/`, approved scope `audit_output/F_RG_2_REMEDIATION_PROPOSAL.md`.
**Independence:** every check re-executed in this review with review-scoped evidence under `audit_output/frg2_review/`; pre-fix code materialized fresh from `5f32431` for before/after comparisons. No production code, tests, reports, or project state modified.

---

## Verdict: **ACCEPTED**

All 12 review requirements and every special-scrutiny item are verified. The platform-selected-version shape is correctly parsed by both the extractor and the independent oracle; requested versions are never fabricated; the oracle-completeness reconciliation closes line-by-line (1,710/1,710 classified, 25/25 previously-skipped lines accounted, 54/54 skip-orphan model reproduced and resolved); no orphan is promoted; `(c)`/`(n)` semantics are byte-unchanged; the entire remaining micrometer oracle delta (23 identities) is attributable to the explicitly out-of-scope F-RG-1 shape with **0 WRONG and 0 unexplained**; and all reported gates reproduce exactly (49/49, 43/43, `67e638d8`, `f62c7e25`). Three Low/Info findings are recorded (§2) — none affects correctness of this commit.

## 1. Findings (ranked)

| ID | Severity | Finding |
|---|---|---|
| **F-RG2-R1** | **Low (pre-existing trait, not introduced by this commit)** | The oracle's diagnostics truncate detail lists (`sorted(missing)[:5]` and the sibling slices) while the **counts and underlying sets are complete** (verified: printed count 23 == module-API set 23). A reader of raw output sees 5 of 23 tuples — the implementation report's first-pass classifier mis-parsed exactly this way before self-correcting via the module API. Recommend (future, out of scope): print full sets or raise the slice. Accounting correctness is unaffected. |
| **F-RG2-R2** | **Low (latent, cosmetic)** | Children of a platform+`not_resolved` parent would receive an empty-string `parent_requested_version` qualifier (`parent.get("requested_version", "")` path). **0 occurrences on both real corpora** (verified). No fabrication (the value is honestly empty), but payload-contract consumers should tolerate the empty-string form. |
| **F-RG2-R3** | **Info** | Commit subject reads "(5)-hardening" where "§5 hardening" was intended (character mangling at commit time). Documentation cosmetic only. |

**Known scope-level limitation (correctly disclosed by the implementation, re-verified here):** exact oracle agreement on micrometer-core is agreement *modulo* the F-RG-1 conflict+elision delta (23 identities) — literal exit-0 is unreachable without the prohibited F-RG-1 work; this review confirmed 23/23 attribution (§6).

## 2. Changed-file and scope verification (req 1)

```
$ git show --stat 3fbc317
 analysis/lock_graph/gradle.py   |  86 ++++++++--
 tests/test_lock_graph_gradle.py | 341 ++++++++++++++++++++++++++++++++++++++++++++++-
 tools/oracle_gradle.py          |  39 ++++-
 3 files changed, 451 insertions(+), 15 deletions(-)
```
- Parent = `5f32431…` **exactly** ✓; branch `fix/rg2-platform-selected-version` ✓.
- Exactly the three proposal-§6-authorized files; the only deleted test lines are the 2 §5-sanctioned assertion sets + 3 comment lines (§8 below).
- Working tree: only the pre-existing `M data/.vuln_cache.json` — preserved; no unrelated changes (all diff hunks inspected: platform branches, qualifier, §5 hardening, oracle branch + sentinel, tests — nothing else).

## 3. Code inspection (req 2, 4, 7; special: path isolation)

- **Platform branch (extractor + oracle): purely additive** before the `len(parts) != 3` fall-through. The **3-part conflict path has zero diff lines** in both files — ordinary conflict resolution is unchanged.
- **Requested versions never fabricated (req 4):** platform nodes carry `"requested_version": ""` (falsy → no `requested_version` qualifier is ever emitted for them); the real-payload check found **0** platform edges with a `requested_version` qualifier and **0** empty-string `requested_version` qualifiers anywhere (`reconciliation.txt` §I). The disclosure qualifier is `version_selected_by_platform` only.
- **Marker scoping (special):** `(*)` stripping exists **only in the 2-part platform branch** of both implementations; the oracle's 3-part `version = selected` (marker-retaining) line is untouched — the F-RG-1/O-RG-1 pair stays open by design.
- **§5 hardening:** unparseable **leaf** → `invalid_nodes` tally + named limitation; unparseable node **with subtree** → `EXTRACTION_ERROR` retained (look-ahead helper `_has_deeper_following`).
- **Oracle skip-orphan:** `None`-parse plants an `unknown` sentinel; `parent is None or unknown` children are excluded from `direct` **and** from expectations (project-parent and depth-1 branches code-identical to before).

## 4. Real-report verification (req 3)

- **mockito-core:** pre-fix vs post-fix extraction — **FULL edge payload byte-identical** (106 edges, all tallies identical except the additive `invalid_nodes: 0`); platform edges on mockito: **0** (no platform lines exist there — the shape test cannot accidentally pass on it). Oracle side unchanged: 0 WRONG / 2 MISSING (the F-RG-1 pair).
- **micrometer-core:** pre-fix = `EXTRACTION_ERROR` at `io.netty:netty-transport -> 4.2.20.Final` (the defect, reproduced); post-fix = `VERIFIED_EDGES_AVAILABLE`, 547 edges (493 VERIFIED), tallies reconciled (§5).

## 5. Oracle completeness reconciliation (req 5, 6; special — no matching-total handwaving)

**Full line accounting of micrometer-core (1,710 source lines):** blank/skipped 65 · task banner 1 · depth-0 headers 102 · project refs 20 · **platform 2-part 25** · 3-part conflict 161 · **F-RG-1 combo 48** · plain 3-part 1,279 · `(n)`-without-arrow leaves 9 · unparseable-other **0** → **1,710/1,710 classified, zero unaccounted** (`reconciliation.txt` §C).

- **The 25 previously-skipped selected-version lines: 25/25 individually listed** with parsed identity + selected version + class (24 at depth 1 = direct declarations; 1 at depth 2 = edge child) — raw-regex recount 25 == parsed 25 (§D).
- **The 54 skip-orphaned subtree cases:** the review's rg_verify2 None-on-skip model **reproduces 54 exactly**; the true pre-fix code path (stale-slot) misattributed those children to *wrong* parents or `direct`; post-fix: **0 unknown-parent nodes, 0 orphans, all 54 now parented** (§E). **No orphaned transitive is promoted to direct:** extractor `direct_declarations` = 305 == independent count of genuine depth-1 non-constraint parseable lines (305); 0 sentinel identities leak into expectations; the S11 unit test pins the exclusion.
- **Diagnostic truncation (special):** printed MISSING count 23 == underlying set 23; printed tuple list truncated at 5 (`[:5]`) — **accounting complete, display truncated** (finding F-RG2-R1).

## 6. F-RG-1 attribution (req 8)

48 conflict+elision combo lines (independently reclassified) collapse to 17 unique child identities / 23 unique MISSING edge identities after dedup. Independent module-API recomputation: expected 516 / got 493 / **WRONG 0** / MISSING 23 → **F-RG-1-combo-attributable 23/23, unexplained 0** — every MISSING tuple touches a combo identity (child- or parent-side, both mechanisms being F-RG-1's marker-contamination). `(c)` and `(n)` comparisons: **micrometer 24=24 and 0=0; mockito 3=3; 0 wrong / 0 missing on both** (independently recomputed).

## 7. The nine `(n)`-without-arrow leaves (req 9)

All 9 classified, named line-by-line in `limitations` (line numbers 543/557/558/559/1222/1224/1250/1251/1689), `tallies.invalid_nodes == 9`, **not silently discarded**. Leaf-removal invariance test: deleting all 9 lines leaves the oracle's expectation sets **byte-identical** — they contribute no expectation either way, so nothing is lost from the comparison and nothing is fabricated. (Semantic note carried from the implementation report: these are unresolvable-configuration direct declarations with no printed version — a future F-RG-3-adjacent task may reclassify them; out of scope here.)

## 8. The two modified malformed-output tests (req 10)

Diff inspected hunk-by-hunk. Both changes assert exactly the approved §5 behaviour (leaf → `!= EXTRACTION_ERROR` + `invalid_nodes == 1` + non-empty `limitations`; the with-subtree fatal case is separately pinned by `test_frg2_s14`). **No unrelated guarantee weakened:** `edges == []` retained in both (never-fabricate), disclosure (`limitations`) retained, the undecorated-garbage half of `test_malformed_output_is_disclosed_not_fatal` untouched, and the tally assertion is *added* (strictly stronger). Test accounting: 33 existing untouched + 2 §5-updated + 14 new = **49**.

## 9. Independent test and gate reproduction (req 11)

| Gate | Reported | Independently observed | Evidence |
|---|---|---|---|
| Gradle suite | 49/49 | **49/49** | review run |
| Oracle two-direction (stored R2.6.2 probe pair) | reject 1 / accept 0 | **reject exit 1 / accept exit 0** | `review_targeted_gates_stdout.txt` (11/11) |
| **Genuine two-direction (special)** | — | pre-fix extractor's **real** output on the platform fixture = `EXTRACTION_ERROR, edges=[]` — identical to the S12 test's payload (not a strawman) → new oracle **rejects exit 1 naming the platform identity**; partial payload (platform edges removed) → also rejected; post-fix payload → **accepted exit 0** | `genuine_two_direction.txt` |
| W1 | 43/43 | **43/43** | gate run |
| npm byte-stability | `67e638d8` | **`67e638d8`** (double-run identical, 1928 = stored 1:1) | gate run |
| Full regression | 27 / 5,058 / 67 | **27 failed / 5,058 passed / 67 skipped (22:07)** | `review_full_regression.log` |
| Failure identities | `f62c7e25` | **27/27 byte-identical, `f62c7e25`** | `review_failure_ids_norm.txt` |

## 10. Downstream leakage and unrelated changes (req 12)

Fresh full-pipeline re-scans of both real scan dirs at the reviewed tree: **mockito 106 gradle edges, CDX gradle-derived 0, SPDX gradle-derived 0; micrometer 547 edges, CDX 0, SPDX 0** (`genuine_two_direction.txt`). W1 payload leak checks green. No unrelated changes (§2).

## 11. Remaining limitations

1. F-RG-2's oracle agreement on micrometer is modulo the F-RG-1 delta by scope (§1/§6) — F-RG-1 (proposal `F_RG_1_REMEDIATION_PROPOSAL.md`) remains the open priority-2 remediation.
2. F-RG2-R1/R2/R3 as recorded (§1) — none blocking, none introduced as regressions.
3. Real-corpus coverage remains the two-project sample (mockito-core, micrometer-core) — no broader Gradle-version claims.

## 12. Verdict statement

**ACCEPTED.** `3fbc317` faithfully implements the approved F-RG-2 proposal (extractor + mandatory oracle pairing + §5 hardening), passes red-first discipline (11 red / 3 green preserved from the implementation's evidence and consistent with this review's reproductions), and reproduces every reported gate exactly. This review does not authorize merge, fast-forward, push, production integration, F-RG-1 work, or R3.

**Review stopped here as instructed.**
