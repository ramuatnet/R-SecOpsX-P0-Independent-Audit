# FRG_1_INDEPENDENT_REVIEW.md

**Independent review of the F-RG-1 Gradle conflict/elision remediation — 2026-11-17 · read-only**
**Subject:** commit **`20542e319e4c102163ecb04cc30ca258cf33bc82`** on `fix/rg1-gradle-conflict-elision` (parent **`3fbc317dfbef917ca7205059f81bbbe33936a744`** = current `feature/r2-multiecosystem-graph` HEAD; NOT integrated).
**Governing documents:** `audit_output/F_RG_1_REMEDIATION_PROPOSAL.md` (source of truth), `F_RG_1_IMPLEMENTATION_REPORT.md`, `frg1/REVIEW_PACKAGE.md`.
**Independence:** every check re-executed in this review with review-scoped evidence under `audit_output/frg1_review/`; pre-fix code materialized fresh from `git show 3fbc317` (never from implementation artifacts); no source, test, or implementation commit modified.

---

## Verdict: **ACCEPTED**

All 18 review requirements and every special-scrutiny item are verified. The paired extractor/oracle fix is surgically scoped (one new `(*)` site per file, on the 3-part conflict path only — the F-RG-2 platform branches carry zero diff lines); the delta between pre-fix and post-fix extractions on both real reports is **exactly** the 25 F-RG-1 combo identities (2 mockito + 23 micrometer), with every `gone` tuple the marker-contaminated counterpart of its `new` tuple and every `(c)`/`(n)` identity byte-unchanged; line accounting closes 1,710/1,710 + 462/462 with zero unclassified lines and 54/54 combo lines individually verified pre/post against both implementations; the genuine two-direction proof uses the **actual pre-fix output** (field-identical to the byte-embedded payload); and every gate reproduces exactly (60/60, 25/25, 43/43, `67e638d8`, mockito 103/103 exact, micrometer **first exact oracle agreement 516/516 exit 0**, zero-leak, regression 27/5,069/67 with three-way identity match `f62c7e25`). Five Info-level observations are recorded (§1) — none blocking, none a correctness defect.

## 1. Findings (ranked)

| ID | Severity | Finding |
|---|---|---|
| **F-R1G-R1** | **Info** | The full-pipeline diagnostic's `constraints` counter counts **unique (child_name, child_version) pairs** (post-fix micrometer: 21) while the pre/post accounting counts **unique 4-tuples** (24) — different counting dimensions of the SAME verified-unchanged `(c)` set (24=24 byte-identical, §7). Display convention of the diagnostic script; semantics unaffected. |
| **F-R1G-R2** | **Info** | M7 (`test_frg1_m7_full_mockito_exact_reconciliation`) depends on the preserved real-corpus evidence and **skips honestly when absent** (reproduced: 1 skip in the clean temp worktree). In-worktree it runs and passes (103/103). Documented design; no gate is silently lost. |
| **F-R1G-R3** | **Info** | Pre-existing `SyntaxWarning: "\-" is an invalid escape sequence` from a fixture string (`|    \--- …` single-backslash) — present since the R2.6.2-era C_TREE fixture (warning line = pre-existing fixture, unchanged by this commit). Cosmetic; raw-string cleanup is hygiene-batch material. |
| **F-R1G-R4** | **Info** | M9's green-phase assertion correction (`graph_status != EXTRACTION_ERROR` instead of `== VERIFIED_EDGES_AVAILABLE`) — **verified not to weaken the disclosure guarantee** (§11): the tally, named limitation, no-fabrication and with-subtree-fatal assertions all remain; the loosened envelope matches the established `test_malformed_constraint_output_is_disclosed` convention. Disclosed in the implementation report §4/§7. |
| **F-R1G-R5** | **Info (review-process note, not an implementation defect)** | A cross-checker agent's spot-check of two micrometer combo lines initially reported a "discrepancy" against my paraphrased claim (I had written the shapes as single concatenated lines; the raw report prints parent-line + child-line pairs, e.g. `grpc-stub:1.62.2 -> 1.85.1` with `grpc-api:1.85.1 (*)` beneath at raw lines 918–919 / 1365–1366). The agent confirmed the underlying evidence fully holds (both identities appear as clean NEW-VERIFIED with matching contaminated GONE entries). The discrepancy was in the review prompt's wording, not in the implementation. |

**Known scope-level limitation (correctly disclosed by the implementation, re-verified here):** the 7-row proposal matrix is implemented 1:1 as M1–M7; M8–M10 are the authorization-mandated compat pin and the §2.5/§2.2 semantics pins (the authorization's scope items 5–7); the s8 rewrite is the sanctioned change (§10).

## 2. Branch, commit, scope (req 1)

```
$ git rev-parse HEAD                                → 20542e319e4c102163ecb04cc30ca258cf33bc82
$ git rev-parse 20542e3^                            → 3fbc317dfbef917ca7205059f81bbbe33936a744 (expected parent ✓)
$ git rev-parse feature/r2-multiecosystem-graph     → 3fbc317dfbef917ca7205059f81bbbe33936a744 (feature UNTOUCHED ✓)
$ git show --stat 20542e3                           → 3 files, +447/−17
    analysis/lock_graph/gradle.py     |  39 +++-
    tests/test_lock_graph_gradle.py   | 404 ++++++++++++++++++++...-
    tools/oracle_gradle.py            |  21 +++-
$ git branch -r --contains HEAD                     → (empty — never pushed ✓)
```
Working tree: only the pre-existing `M data/.vuln_cache.json` + 6 untracked entries — **not included in the commit** (req 18 ✓; `git diff --stat 20542e3` over the 3 files = empty).

## 3. Red-first evidence (req 2)

**Independently reproduced from the committed state alone:** the committed test file copied into a **temp worktree at `3fbc317`** (pre-fix code + post-fix tests) yields **7 failed / 52 passed / 1 skipped**:

```
FAILED test_frg2_s8_conflict_combo_frg1_semantics   FAILED test_frg1_m1_...
FAILED test_frg1_m2_...   FAILED test_frg1_m3_...   FAILED test_frg1_m3b_...
FAILED test_frg1_m9_...   FAILED test_frg1_m10_...
7 failed, 52 passed, 1 skipped
```

**Reconciliation with the implementation's "8 failed / 52 passed":** the eighth red is **M7** — it ran and failed in the worktree (corpus present; 101 ≠ 103) but **skips in the clean temp worktree** (no corpus — F-RG-1G-R2). 7 red + 1 corpus-dependent red = the implementation's exact 8-red set. Preservation pins (M4/M5/M6/M8) green pre-fix. Temp worktree removed after the run. Evidence: `frg1_review/logs/` (red reproduction inline in the run output).

## 4. Independent code inspection (req 3, 5, 6, 7, 8, 9)

- **Hunk isolation (req 5, 8):** `git diff 3fbc317 20542e3` = exactly 2 hunks per code file (gradle.py @@28 docstring + @@191 conflict branch; oracle @@22 docstring + @@119 3-part path). The F-RG-2 platform branches (`len(parts) == 2`) appear in **neither hunk**. `grep -n "re.sub"` census: the `(*)` strip regex exists at exactly 3 sites per file — gradle.py :136 (left-side, pre-existing), :150 (platform branch, pre-existing), :213 (new selected-side, the F-RG-1 fix); oracle :98/:110/:133 (same roles). The only new marker-handling code is on the 3-part conflict path.
- **`-> (*)` (req 6):** trace + M10 green post-fix: selected that is empty once the marker is stripped ⇒ `not_resolved=True`, requested-version disclosed, **no fingerprint** (contract mints none for non-VERIFIED) — requested-but-unresolved preserved.
- **Unknown markers (req 7):** `re.search(r"\([^)]*\)\s*$", selected_clean)` → `return None` (extractor) / `return None` (oracle) — strict-unparseable, no fabricated version; file policy is F-RG-2 §5 (leaf → tally+disclosure; with-subtree → fatal). M9 green post-fix; both halves assert no emitted edge and the with-subtree fatal.
- **Oracle independence (req 4):** `tools/oracle_gradle.py` imports only `json, re, sys, pathlib` — zero production imports, no shared parsing functions (the marker strip is re-derived in the oracle's own code).
- **`(c)`/`(n)` (req 9):** the pre-arrow end-of-body marker loop (gradle.py :117–123; oracle :86–90) is **unchanged** and is what consumes trailing `(n)`/`(c)` on either side of the arrow (established R2.6.1/R2.6.2 behavior). Pre/post identity accounting proves the sets are byte-unchanged: micrometer `(c) pre=24 post=24 gone=0 new=0`, `(n) 0=0`; mockito `(c) 3=3`, `(n) 0=0` (§7). M8 asserts the constraint/not-resolved `resolution_status` values explicitly.

## 5. Real-report line accounting (req 10; special scrutiny)

**No aggregate matching-total handwaving** — every source line classified (`frg1_review/logs/line_accounting.txt`):

| Report | Lines | Classes | Unclassified | Combo lines verified |
|---|---|---|---|---|
| micrometer | **1,710/1,710** | blank 65 · task 1 · headers 102 · project 20 · platform 2-part 19 (+6 elision) · **combo 48** · plain-conflict 161 · plain-3part 1,279 · (n)-leaf 9 | **0** | **48/48, 0 mismatches** |
| mockito | **462/462** | blank 56 · task 13 · headers 124 · project 8 · platform 0 · **combo 6** · plain-conflict 16 · plain-3part 239 · (n)-leaf 0 | **0** | **6/6, 0 mismatches** |

Each combo line is verified **four ways**: pre-fix parse = marker-contaminated selected version; post-fix parse = CLEAN selected version; pre-fix oracle = marker-carrying; post-fix oracle = clean. Micrometer's class counts cross-check exactly with the F-RG-2 review's independent 1,710-line accounting (48 combo / 161 plain-conflict / 25 platform / 9 (n)-leaves / 20 project).

## 6. Mockito 103/103 and Micrometer 516 exact agreement (req 11, 12)

Independently re-run (review-scoped `real_report_validation.py`, exit 0):

| | mockito-core | micrometer-core |
|---|---|---|
| Extractor | 106 edges, **103 VERIFIED** (101 + 2 combo @ clean `33.4.0-jre`) | 547 edges, **516 VERIFIED** (493 + 23 combo) |
| Oracle | exit 0 · **0 WRONG / 0 MISSING** | exit 0 · **0 WRONG / 0 MISSING** (VERIFIED), 0 (c), 0 (n), 0 constraint-confidence mismatches |
| Result | **EXACT** | **EXACT — first exact agreement (the F-RG-1 delta is closed)** |

## 7. Delta accounting (req 10; special scrutiny — no accidental effects)

Pre/post extraction from **fresh materializations** of both versions (`pre_post_accounting.txt`), every changed identity listed:

- **mockito:** VERIFIED gone 0 / new 2 (the two clean combo identities) · UNRESOLVED-empty gone 2 / new 0 (their contaminated counterparts) · (n) 0/0 · **(c) 3 = 3 byte-identical**. Edge count 106 = 106.
- **micrometer:** VERIFIED gone 0 / new **23** (each `gone` tuple is exactly its `new` tuple with ` (*)` appended to the child version — e.g. `('…grpc-api','1.85.1')` ⇐ `('…grpc-api','1.85.1 (*)')`) · UNRESOLVED-empty gone 23 / new 0 · (n) 0/0 · **(c) 24 = 24 byte-identical**. Edge count 547 = 547. All other tallies unchanged (direct 305, dup 649, invalid_nodes 9, constraint_entries 87).

**Conclusion: the ONLY identities affected across both real reports are the 25 F-RG-1 combo identities.** Ordinary conflict resolution (161 + 16 plain-conflict edges), the F-RG-2 platform path (19 + 6 elision + 25 lines), `(c)`, `(n)`, direct accounting and fingerprints are untouched — the special-scrutiny requirement passes. (The remaining 7/31 UNRESOLVED-empty edges are the disclosed project-parent `(c)`-side/`(c)`-class disclosures — unchanged, and they mint no fingerprint.)

## 8. Genuine two-direction (req 14)

The proof uses the **ACTUAL pre-fix extractor output, verified byte-relevantly**:
- `FRG1_PREFIX_PAYLOAD` (embedded in the committed test) vs a **fresh extraction by the pre-fix code materialized from `git show 3fbc317`**: identity-relevant fields **equal**, qualifiers **equal**; the only field difference in the full JSON is the `source` path form (relative vs absolute — artifact of capture, not data). Evidence: `pre_post_accounting.txt` §payload.
- Unit (m3b, green at post-fix): corrected oracle **REJECTS** that payload (exit 1, `MISSING (VERIFIED)` naming the clean guava identities) and **ACCEPTS** the post-fix extraction (exit 0).
- **Real level:** the full 106-edge pre-fix mockito payload (`frg1/logs/mockito_prefix_edges.json`) is rejected exit 1 (MISSING 2 — clean identities); the post-fix payload accepted exit 0 (`real_two_direction.txt`).
- The established stored probe pair (R2.6.2) also reproduces: reject exit 1 / accept exit 0 (`gates_driver_stdout.txt`).

## 9. Gates reproduced (req 15, 16)

| Gate | Implementation | Review re-run |
|---|---|---|
| Gradle suite | 60/60 | **60/60** |
| ReDoS | 25/25 | **25/25** |
| Targeted driver | 13/13 | **13/13, "ALL TARGETED GATES GREEN"** (W1 **43/43**; npm **`67e638d8`** byte-exact; probe oracle two-direction; zero-leak) |
| Real reports | mockito 103 exact; micrometer 516 exact | **reproduced exactly** (§6) |
| Downstream full-pipeline | zero-leak both | **CDX gradle 0 / SPDX gradle 0 both; join npm-only** (edges_seen 103/516, matched 0) — `real_fullpipeline.txt` |
| Full regression | 27/5,069/67 (20:33) | **27/5,069/67 (21:10)** |
| Failure identities | 27/27 `f62c7e25` | **27/27, sha256 `f62c7e25`, byte-identical to baseline AND to the implementation run (three-way)** |

## 10. The 11 new tests and the s8 rewrite (req 13)

Committed inventory verified: exactly 11 `test_frg1_m*` defs (m1, m2, m3, m3b, m4–m10); `FRG1_PREFIX_PAYLOAD` embedded; M7 corpus guard present; **no** def named `test_frg2_s8_conflict_marker_semantics_untouched` remains (the name survives only in comments). The s8 rewrite is the sanctioned change: the former pin asserted the **defect state** (marker-contaminated UNRESOLVED) while F-RG-1 was out of scope; the rewritten `test_frg2_s8_conflict_combo_frg1_semantics` asserts the remediated semantics (clean `33.4.0-jre`, VERIFIED, `conflict_resolved` + `subtree_elided`, fingerprint, requested versions 32.0.1/32.1.3 per the real pairing, direct_declarations == 3 unchanged) — strictly a pin transition, no guarantee lost.

## 11. Special scrutiny — M9 assertion correction (req special)

The committed M9 asserts: `graph_status != EXTRACTION_ERROR` · `tallies["invalid_nodes"] == 1` · a limitation **naming gd-child** · **no emitted edge** for gd-child · and (second half) `EXTRACTION_ERROR` + `edges == []` for the with-subtree case. The disclosure guarantee is intact: the dropped node is tallied, named, never fabricated into an edge, and the fatal policy holds where parentage would be lost. The loosened envelope (`!= EXTRACTION_ERROR` vs the draft's `== VERIFIED_EDGES_AVAILABLE`) is the honest one for an all-dropped fixture (`NO_VERIFIED_EDGES`) and matches the pre-existing `test_malformed_constraint_output_is_disclosed` convention. **No weakening.**

## 12. Remaining limitations

1. M7's real-corpus gate is checkout-dependent (skips honestly without the corpus; F-RG-1G-R2) — in-worktree it ran and passed.
2. Real-evidence coverage remains the two-project JVM sample (mockito, micrometer) — no broader Gradle-version claims.
3. This review re-ran each gate once (the deterministic gates exactly; no multi-pass flake study was needed — all were green on single runs and the redos flake F-R3 did not occur).
4. Review-scoped evidence under `audit_output/frg1_review/` (logs + scratch; the scratch pre-fix materialization is an exact `git show` output).

## 13. Verdict statement

**ACCEPTED.** `20542e3` faithfully and surgically implements the approved F-RG-1 proposal (paired extractor + independent-oracle selected-side marker strip, §2.2/§2.5 semantics pins), demonstrates the defect red-first reproducibly from the committed state, proves genuine two-direction against the actual pre-fix output, closes the mockito (103/103) and micrometer (516/516 — first exact agreement) reconciliations with line-level completeness (1,710 + 462 lines, 0 unclassified, 54/54 combo lines verified), touches nothing outside the 25 F-RG-1 combo identities on both real corpora, and reproduces every reported gate including a three-way byte-identical failure-identity match (`f62c7e25`). The five Info findings are non-blocking disclosures. This review does not authorize merge, fast-forward, push, production integration, or R3.

**Review stopped here as instructed.**
