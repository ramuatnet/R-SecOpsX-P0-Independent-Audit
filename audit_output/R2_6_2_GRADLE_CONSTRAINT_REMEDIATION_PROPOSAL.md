# R2.6.2 — Gradle Constraint Semantics: Investigation & Remediation Proposal
## Investigation and Proposal ONLY · No Implementation · 2026-11-15

**Basis:** finding F-R1 from `R2_6_1_FINAL_REVIEW.md` (Medium, latent, pre-existing since R2.2): Gradle `(c)` lines — documented as "a dependency constraint, **not a dependency** … look for the matching dependency elsewhere in the tree" (Gradle User Manual, viewing_debugging_dependencies.html) — currently emit **VERIFIED dependency edges**.
**Starting state verified:** `feature/r2-multiecosystem-graph` @ `6dc55661daa8eaf6…` (post-FF integration; R2.6.1 `(n)` remediation integrated).

**Proposal in one sentence:** reclassify `(c)` entries as **disclosed non-dependency evidence** — UNRESOLVED disclosure edges (mirroring the approved R2.6.1 `(n)` pattern) with `GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY`, no fingerprint, plus a `constraint_entries` tally — with **no tree matching** in v1, an independently rewritten oracle, and a bounded 3-file change identical in shape to R2.6.1.

---

## 1. Phase 1 — Existing behavior (exact execution path, verified by reading + live probes)

All references at HEAD `6dc55661daa8eaf69365076ea1d9ddd7a3e8bed7`:

| Step | Location | Behavior |
|---|---|---|
| 1. `(c)` parsed | `analysis/lock_graph/gradle.py:105` — `constraint_selected = bool(re.search(r"\(c\)\s*$", body))`; marker stripped at the `re.sub(r"\s*\([nc]\)\s*$", "", body)` line | `(c)` and `(n)` share one strip path (the docstring correctly says they are distinct; the code now distinguishes them — but only `(n)` changed classification) |
| 2. Classification | `gradle.py:140-141` — `node["constraint_selected"] = True` is set, but the node keeps `version` unchanged | A constraint node is indistinguishable from a resolved dependency node for all downstream purposes |
| 3. Version interpretation | the printed version becomes `node["version"]` (resolved identity) | The constraint's required version is treated as the in-use resolved version |
| 4. VERIFIED + fingerprint | edge construction `gradle.py:~246-260` → `contract.build_edge(...)`; both purls present → `confidence=VERIFIED` (`contract.py:110-125`); fingerprint minted (`contract.py:128-131`) | Constraint-only entries mint VERIFIED edges **and fingerprints** |
| 5. Parent-side / child-side | `gradle.py:212` (`stack.append((depth, node))`) — a `(c)` node can become a PARENT; its children get VERIFIED edges from the constraint entry. As a child, the `(c)` line gets a VERIFIED edge from its printed parent | Both sides fabricate relationships; no constraint-specific status exists |
| 6. Depth-1 counting | `gradle.py:163-166` — a depth-1 `(c)` line increments `direct_declarations` | Constraints are counted as the project's direct dependencies |
| 7. Downstream reach | `reporting/cyclonedx_export.py:584` (VERIFIED gate), `reporting/spdx_export.py:433+` (VERIFIED gate), `scanner/dependency_intelligence.py` join (VERIFIED-only index) | A constraint edge IS VERIFIED → it **serializes into CycloneDX `dependsOn` and SPDX `DEPENDS_ON`** and can mint join parents |

**Live probes (evidence, this investigation):**
- `r26_2/logs/phase1_constraint_probe.txt` — fixture with a constraint-only child: extractor emitted `gd-parent@1.0.0 → gd-constrained@2.0.0 | VERIFIED | ['configuration','constraint_selected'] | fingerprint sha256:aac7b201…`. A fabricated dependency relationship with a durable fingerprint.
- `r26_2/logs/phase1_constraint_probe_edges.json` + `r26_2/logs/phase1_oracle_shared_assumption.txt` — the **current oracle PASSES this payload (exit 0)**: it expects the constraint edge as VERIFIED. The oracle shares the `(c)` misclassification (its `parse_node` only models `(n)`) — exactly the shared-assumption failure mode the R2.6.1 review flagged for `(n)`.

## 2. Phase 2 — Correct semantic contract (proposed classification model)

| Report line class | Marker | Proposed classification |
|---|---|---|
| Resolved dependency | none, `(*)`, `-> S` (selected) | VERIFIED edge at the selected version (unchanged; `(*)` keeps `subtree_elided`) |
| Unresolved dependency | `(n)`, missing `->` selection | UNRESOLVED `GRADLE_VERSION_NOT_RESOLVED` (R2.6.1, unchanged) |
| **Dependency constraint entry** | **`(c)`** | **NOT a dependency → UNRESOLVED disclosure edge, never VERIFIED:** `child_version=""` (or parent side, per below), `requested_version=<constraint version>` (child side) / `parent_requested_version` (parent side), `resolution_status=GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY`, `constraint_version` qualifier carrying the printed constraint version; **no fingerprint** (contract: fingerprints only for VERIFIED); **`constraint_entries` tally**. Parent side: children of a constraint entry → UNRESOLVED with `parent_requested_version` + same status (mirrors the R2.6.1 `(n)` parent-side handling). Depth-1 `(c)` lines are counted as `constraint_entries`, **not** as `direct_declarations`. |
| Other annotations | reason text, unknown decorations | unchanged (unparseable → `EXTRACTION_ERROR` disclosed) — flagged as an open format question (§7 limitations) |
| Malformed / incomplete | `g:a:` etc. | unchanged (`EXTRACTION_ERROR` disclosed) |

**Rationale:** the contract's existing downgrade rule does the classification — a constraint entry carries no *resolved* version, so the edge cannot be VERIFIED without new fabrication logic. Mirroring the R2.6.1 `(n)` pattern (UNRESOLVED + requested/qualifier + status + tally) keeps the disclosure **in the payload** (per-entry evidence retained: module identity + constraint version travel as qualifiers), so nothing is silently discarded, while VERIFIED-only downstream consumers (CycloneDX/SPDX/join) structurally cannot serialize it. Alternative considered — no edge at all + count-only tally — was rejected: it discards per-entry evidence from the payload.

**Contract invariants preserved:** no new confidence levels; fingerprints only for VERIFIED; identity/provenance qualifiers intact; dedupe key (identity+confidence) works unchanged; deterministic extraction.

## 3. Phase 3 — Matching constraint entries to actual dependencies (investigated; NOT proposed for v1)

Findings:
1. **What would constitute a valid match:** same `group:artifact` identity, same configuration context, appearing as a resolved dependency node elsewhere in the same report. Per the Gradle docs, the real dependency is printed elsewhere — so a match is structurally possible.
2. **Configuration context matters:** constraint entries apply per configuration; matching across configurations would fabricate cross-scope relationships.
3. **Version equality is NOT sufficient as the sole criterion:** the constraint's printed version is the *required* version; the resolved dependency elsewhere may legitimately differ (the constraint constrains, it does not fix). A version-equality-only match would also silently "verify" an unrelated same-version dependency.
4. **Multiple candidates:** several resolved entries of the same module under one configuration (duplicate versions) → any automatic pick is a fabricated selection; safe handling requires AMBIGUOUS-style disclosure, not selection.
5. **Avoiding unrelated-dependency capture:** any matching rule must not promote an unrelated module to satisfy a constraint — this needs real-output validation.
6. **Determinism/auditability:** a pure identity+configuration match *is* deterministic, but its *correctness* cannot be established from synthetic fixtures alone.

**Conclusion (per mandate §3):** the available report structure does not establish a *safe* match without real-corpus evidence, and matching adds no edge value in v1 — the resolved dependency, wherever it appears, is **already extracted VERIFIED from its own line**. **v1 therefore performs NO matching**; constraint entries are disclosed as such. Tree matching is listed as an OPTIONAL enhancement, blocked behind `REAL_GRADLE_EVIDENCE_NOT_ESTABLISHED` (real samples needed to validate both the print format and the match rule).

## 4. Phase 4 — Red-first test matrix (proposed; nothing modified in this investigation)

All tests land in `tests/test_lock_graph_gradle.py` (same module as R2.6.1's). Existing test `test_c_marker_constraint_selected_is_resolved_and_disclosed` **pins the current incorrect behavior and must be REWRITTEN** in the remediation (disclosed test change — it asserts a per-docs-wrong classification).

| # | Scenario | Fixture (sketch) | Expected classification | Expected edges | Disclosure | Fingerprint | Downstream |
|---|---|---|---|---|---|---|---|
| 1 | Constraint-only entry | parent → `g:a:2.0.0 (c)` | **RED pre-fix** (currently VERIFIED+fp) | 1 UNRESOLVED `GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY`, child_version="" | `requested_version=2.0.0`, `constraint_version` | none | absent from CDX/SPDX |
| 2 | Constraint + matching resolved dependency elsewhere in tree | `(c)` line + separate resolved `g:a@2.0.0` under another parent | both present: constraint → UNRESOLVED disclosure; resolved → VERIFIED (from its own line) | 1 UNRESOLVED + 1 VERIFIED | as above | fp only on the VERIFIED resolved edge | CDX carries only the VERIFIED one |
| 3 | Constraint + unrelated same-name module | `(c)` for `g:common:1.0`; unrelated resolved `g2:common:1.0` | constraint UNRESOLVED; unrelated dependency unaffected VERIFIED | as (2) | no cross-contamination | none on constraint | — |
| 4 | Constraint + different resolved version | `(c)` `g:a:2.0.0`; resolved `g:a@2.5.0` elsewhere | constraint UNRESOLVED (constraint version NOT promoted); resolved VERIFIED@2.5.0 | as (2) | constraint_version=2.0.0 retained as qualifier-only | none on constraint | — |
| 5 | Multiple matching candidates | two resolved entries of `g:a` (different versions) + constraint | constraint UNRESOLVED; BOTH resolved edges VERIFIED (no selection) | as (2) ×2 | no AMBIGUOUS invention in this tier; ambiguity analog = disclosure edges | — | — |
| 6 | Parent-side constraint | `g:c:1.0 (c)` as parent with child | child edge UNRESOLVED, `parent_requested_version=1.0`, `GRADLE_PARENT_…CONSTRAINT` status (same `GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY` family) | 1 UNRESOLVED | parent side | none | absent from CDX/SPDX |
| 7 | Child-side constraint | parent → `(c)` line | as scenario 1 | 1 UNRESOLVED | child side | none | — |
| 8 | Constraint under different configurations | same `(c)` under `runtimeClasspath` + `testClasspath` | dedupe by identity+confidence; `configurations` merged on the disclosure edge | 1 UNRESOLVED (merged) | configurations merged (existing dedupe) | none | — |
| 9 | Constraint combined with `(n)` | `g:a:1.0 -> 2.0 (c)` variant and `g:b:1.0 (c) (n)` variants (defensive; real Gradle never prints both) | `(n)` semantics win where present (marker precedence documented); `(c)`+`(n)` → UNRESOLVED, both disclosures | UNRESOLVED | both qualifiers as applicable | none | — |
| 10 | Malformed/incomplete constraint output | `g:a: (c)`, `::: (c)` | `EXTRACTION_ERROR` disclosed (existing path) | 0 | limitations | — | none |
| 11 | Repeated constraint entries | same `(c)` line twice | dedupe with `configurations` merged; `constraint_entries` tally counts marker occurrences | 1 UNRESOLVED | tally reflects occurrences | none | — |
| 12 | Downstream behavior | full-pipeline scan of a `(c)`-bearing fixture | CDX `dependsOn` / SPDX `DEPENDS_ON` / join contain **no constraint-derived relationship** | — | — | — | zero leak |

Red-first accounting: scenarios 1, 6, 7, 12 (and the rewritten existing `(c)` test) fail pre-fix; 2, 3, 4, 5, 8, 9, 10, 11 are preservation-compatible where the underlying resolved behavior is already correct — the honest split will be recorded at implementation time (per the R2.6.1 pattern).

## 5. Phase 5 — Independent oracle strategy

**Current state [VERIFIED by probe]:** the R2.6.1 oracle still shares the `(c)` assumption — it PASSES the fabricated constraint payload (`r26_2/logs/phase1_oracle_shared_assumption.txt`, exit 0, "2 expected = 2 extractor"). The proposal therefore REQUIRES an oracle update:

1. `tools/oracle_gradle.py` `parse_node` independently detects `(c)$` and marks the node `constraint=True` with **no resolved version** (semantics derived from the external documentation, not from the extractor — same independence statement as R2.6.1).
2. Expected sets split three ways: `expected_verified` (constraint identities **excluded**), `expected_constraint` (constraint/parent-constraint identities, UNRESOLVED), project-parent UNRESOLVED (existing separate count).
3. Comparison adds: WRONG/MISSING for the constraint class + a **constraint confidence mismatch** counter (a constraint identity emitted VERIFIED = the exact F-R1 defect).
4. **Rejection proof:** the oracle must reject the CURRENT pre-remediation behavior — the captured probe payload (`phase1_constraint_probe_edges.json` + tree) is the standing rejection fixture: today exit 0 (PASS — wrong), post-remediation-of-the-oracle exit 1 (constraint identity flagged WRONG-VERIFIED). **Acceptance proof:** after the extractor fix, the same fixture yields exit 0 with the constraint identity in the UNRESOLVED class. Both directions recorded in the remediation's oracle validation report (mirroring R2.6.1's two-direction proof).

## 6. Phase 6 — Compatibility and regression impact (assessment)

| Area | Impact |
|---|---|
| Other ecosystems (R2.1–R2.6) | **None** — change confined to `gradle.py` (registry dispatch, contract, join, npm engine, all other extractors untouched) |
| R2.6.1 `(n)` handling | **None** — `(n)` path untouched; `(c)` gets its own branch (marker precedence documented) |
| Existing VERIFIED gradle edges | **None change** — no baseline payload contains a `(c)` line: the W1 synthetic tree has only `(n)`; no real Gradle corpus exists; every recorded gradle baseline (R2.2 fixtures, W1 43/43) is `(c)`-free → all 43 W1 identities and all fingerprints unchanged |
| Real-corpus benchmarks | **None** — no real gradle payloads exist; the 21-benchmark reconciliation is untouched |
| Fingerprints | No existing fingerprint changes (constraint lines currently mint fingerprints only in synthetic probes, which are instruments, not baselines) |
| CycloneDX / SPDX | Post-fix, constraint-derived relationships disappear from serialized output — the intended effect; no other format change |
| Join | Constraint edges become UNRESOLVED → excluded from the index (as `(n)` edges already are); no join-tally change for existing baselines |
| npm byte-stability | Unaffected (npm adapter untouched) — gate re-run anyway |
| Existing failure identities | Unaffected — none of the 27 identities touches gradle; the rewritten `(c)` unit test is a new-style assertion, and the full-regression count reconciles as +N new defs |
| Instrument updates required | `audit_output/r26_1/oracle_fixtures/comprehensive*` (contains one `(c)` line) — expectation updates disclosed at implementation time; the R2.6.1 delivery report's `(c)` row describes the pre-fix behavior and stays unmodified (append-only discipline) |

## 7. Implementation proposal (bounded plan — NOT executed)

**Files expected to change (3, mirroring the R2.6.1 shape):**
1. `analysis/lock_graph/gradle.py` — `(c)` classification: constraint detection in `_parse_node`, UNRESOLVED disclosure edges + `GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY` + `constraint_version`/`parent_requested_version` qualifiers, `constraint_entries` tally, depth-1 reclassification, parent-side handling, docstring update.
2. `tests/test_lock_graph_gradle.py` — test matrix §4 (red-first), rewrite of the existing `(c)` test (disclosed).
3. `tools/oracle_gradle.py` — independent constraint semantics + three-way expected sets + constraint confidence-mismatch counter (§5).

**Mandatory remediation:** everything in §7.1–7.3 above + pipeline validation: new `(c)`-bearing synthetic probe through `python main.py` (downstream zero-leak proof), comprehensive oracle fixture update, full regression with identity diff (`f62c7e25` baseline, count reconciled +N), npm byte-stability (`67e638d8`), determinism, fingerprint rules.

**Optional enhancements (deferred, separate approvals):**
- Constraint→dependency tree matching (§3) — blocked behind real-corpus evidence.
- Constraint reason-subline handling (if real output carries reasons under `(c)` entries — open format question; currently would hit the EXTRACTION_ERROR path).
- `(n)` on configuration headers (F-R3 from the final review).

**Rollback:** single bounded commit on a dedicated branch (`fix/r262-gradle-constraint-semantics`), `git revert` / branch-pointer restore is trivial; no shared-code surface.

**Known limitations:** `REAL_GRADLE_EVIDENCE_NOT_ESTABLISHED` — the remediation is validated on synthetic fixtures + oracle (consistent with the accepted R2.6.1 pattern); real-world constraint-tree correctness cannot be claimed until real `gradle dependencies` output is captured (wrapper download approval-gated; command recorded in `R2_6_1_ORACLE_VALIDATION.md` §4).

**Is real Gradle evidence necessary before acceptance?** Not for the remediation itself (no real corpus exists to regress; the fixture + two-direction oracle proof suffices, matching the R2.6.1 acceptance pattern). It IS necessary before any real-world Gradle claim and before implementing the optional matching enhancement.

## 8. Acceptance criteria (for the future implementation task)

1. Constraint-only entries never produce VERIFIED edges or fingerprints (red-first test proven pre-fix).
2. Constraint evidence retained as disclosed UNRESOLVED edges + `constraint_entries` tally (no silent discard).
3. Parent-side and child-side constraint cases both covered.
4. Oracle independently rejects the pre-remediation payload and accepts the remediated one (two-direction proof).
5. Full regression: identities 27/27 byte-identical (`f62c7e25`), counts reconciled exactly; npm byte-stability `67e638d8`; determinism + fingerprint rules hold.
6. Downstream zero-leak: constraint-derived relationships absent from CycloneDX/SPDX/join (full-pipeline probe).
7. W1 synthetic 43/43 unchanged (fixture is `(c)`-free).
8. No other extractor/contract/join/PURL/npm/RCMSP changes; honest red-first accounting.

---

## Completion gate statement

- **F-R1 is fully understood:** root cause = `gradle.py` treats `(c)` nodes as resolved identities (detection at `gradle.py:105`, no classification distinction at `:140-141`, VERIFIED+fingerprint via the standard build path); downstream reach via the VERIFIED-only gates (`cyclonedx_export.py:584`, `spdx_export.py:433+`, join); the independent oracle shares the assumption (live probe: exit 0 on the fabricated payload).
- **A safe deterministic remediation IS possible** without tree matching: reclassify constraint entries as disclosed UNRESOLVED evidence (R2.6.1 pattern), matching deferred as optional behind real evidence.
- **Approval required to implement:** a dedicated R2.6.2 implementation authorization (bounded 3-file change on a new branch, red-first, oracle rewrite, full gates) — this proposal does NOT authorize it.

**Stopping here. No source, test, fixture, oracle, or branch changes were made; only this proposal and its probe evidence (`r26_2/logs/`) were created.**
