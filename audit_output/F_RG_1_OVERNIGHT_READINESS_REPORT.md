# F_RG_1_OVERNIGHT_READINESS_REPORT.md

**Task:** F-RG-1 (Gradle conflict+elision combo) preparation per nov16task.md §2 — 2026-11-16
**Status: READY_FOR_AUTHORIZATION — implementation NOT performed.**

**Authorization-gate determination (nov16task.md §2):** implementation is
allowed only if "explicit authorization for F-RG-1 implementation exists
in the current task instructions or decision ledger". Verified:

1. **Current task instructions (nov16task.md §2):** preparation is
   authorized unconditionally; implementation is phrased conditionally
   ("### If explicitly authorized") — no unconditional F-RG-1
   implementation authorization is present.
2. **Decision ledger (PROJECT_DECISION_LOG.md D-001..D-034):** no entry
   authorizes F-RG-1 implementation. D-027 and D-033 record the proposal
   delivery and the standing "separate approval required" boundary.
   The proposal itself states "This proposal does NOT authorize
   implementation."

Therefore: all preparation below was performed; **no production code, test
or fixture was modified**; no branch was created; the workstream stops at
the gate as instructed.

---

## 1. Defect reconfirmed at the current integrated HEAD (`3fbc317dfbef917ca…`)

- Proposal: `audit_output/F_RG_1_REMEDIATION_PROPOSAL.md` (read in full; source of truth).
- Root cause: `analysis/lock_graph/gradle.py::_parse_node` conflict path
  captures the selected version **including** the trailing `(*)`
  (`"33.4.0-jre (*)"`) → clean-version test fails → edge emitted UNRESOLVED
  (no fingerprint) instead of VERIFIED at the selected version.
- **O-RG-1 paired defect:** `tools/oracle_gradle.py` strips `(*)` from the
  left body only, so the oracle's expected identity carries the marker too.
- **Current-state reproduction (fresh evidence, this preflight):**
  `audit_output/overnight/preflight/real_report_stdout.txt` — mockito-core
  oracle `MISSING (VERIFIED): 2` with marker-carrying tuples
  `('com.google.auto:auto-common','1.2.2','com.google.guava:guava','33.4.0-jre (*)')`
  and `('com.google.googlejavaformat:google-java-format','1.27.0',…,'33.4.0-jre (*)')`;
  extractor emits both UNRESOLVED (5 unresolved = 3 real `(c)` + 2
  marker-carrying). F-RG-2's independent review verified the 3-part
  conflict path carries **zero diff** (F-RG-2 touched only the 2-part
  platform branch) — the defect is intact, unfixed, at `3fbc317`.
- Measured impact (per proposal + review): mockito 2/106 edges false-
  UNRESOLVED (safe direction, 0 WRONG); micrometer 48 combo lines → 23
  unique MISSING identities — **post-fix, micrometer should reach exact
  oracle agreement (oracle exit 0) for the first time**.

## 2. Verbatim fixtures preserved (read-only; no copies modified)

| Fixture | Location | Lines |
|---|---|---|
| mockito conflict+elision combos | `audit_output/real_gradle/mockito/raw_dependencies.txt` | 115 (`\--- com.google.guava:guava:32.1.3-jre -> 33.4.0-jre (*)`), 119 (`32.0.1-jre -> 33.4.0-jre (*)`), 275 (repeat of the 115 shape in a second configuration) |
| micrometer combo population | `audit_output/real_gradle/micrometer/raw_dependencies.txt` | 48 F-RG-1 combo lines per the FRG-2 review's full line accounting (raw `-> X (*)` pattern also matches 6 platform+elision F-RG-2 combos — class separation is established in `frg2_review/logs/reconciliation.txt` §C) |
| A2 pre-fix edge payloads | `audit_output/real_gradle/mockito/gradle_edges.json` | unchanged reference for identity reconciliation |

Fixtures remain untouched; the implementation task must build its test
fixtures verbatim from these lines (no synthesized versions).

## 3. Allowed change bounds (proposal §4 + nov16task §2)

- Files: exactly `analysis/lock_graph/gradle.py` (selected-side marker
  strip in the conflict path), `tools/oracle_gradle.py` (selected-side
  strip — O-RG-1), `tests/test_lock_graph_gradle.py` (matrix). No other file.
- Branch: nov16task.md names `fix/rg1-gradle-conflict-elision`; the
  proposal names `fix/rg1-conflict-elision-marker`. **Discrepancy
  disclosed** — on authorization the task-file name
  (`fix/rg1-gradle-conflict-elision`) will be used as the later
  instruction, with the deviation recorded in the decision ledger.
- Base: the verified feature HEAD `3fbc317dfbef917ca7205059f81bbbe33936a744`
  (carries F-RG-2, as the proposal requires).
- Semantics to implement (proposal §2): after the arrow cut, strip a
  trailing `(*)` from the selected version; classify on the clean version
  (non-empty ⇒ VERIFIED with `conflict_resolved` + `subtree_elided`
  qualifiers + identity-stable fingerprint); `-> ` empty keeps `(n)`
  semantics; `(*)` before the arrow already handled (preservation test);
  unknown markers after the arrow stay strict-unparseable.

## 4. Red-first test matrix (designed, not implemented — proposal §3)

| # | Scenario | Pre-fix expectation |
|---|---|---|
| 1 | `\--- guava:32.1.3-jre -> 33.4.0-jre (*)` (verbatim mockito:115) → VERIFIED, clean `child_version="33.4.0-jre"`, `conflict_resolved`+`subtree_elided` qualifiers, fingerprint minted | RED (UNRESOLVED, marker-contaminated version) |
| 2 | same shape via `+---` decoration (verbatim mockito auto-common occurrence) | RED |
| 3 | corrected oracle expects the clean VERIFIED identity; **genuine two-direction**: pre-fix real payload REJECTED exit 1 (UNRESOLVED where VERIFIED expected), post-fix ACCEPTED exit 0 | RED (O-RG-1: oracle currently expects the marker tuple) |
| 4 | marker on the LEFT side only (`guava:33.4.0-jre (*)` depth-1) → direct-declaration accounting unchanged | preservation (green) |
| 5 | plain conflict without marker (`-> 33.4.0-jre`) → VERIFIED unchanged | preservation (green) |
| 6 | plain elision without conflict (`guava:33.4.0-jre (*)`) → `subtree_elided` VERIFIED unchanged | preservation (green) |
| 7 | full mockito-core end-to-end: **103 VERIFIED (101+2), 0 WRONG / 0 MISSING** vs corrected oracle | RED |
| 8 (nov16task addition) | F-RG-2 compatibility pin: platform+elision combo (`kotlin-stdlib-jdk8 -> 2.4.21 (*)` class, micrometer) stays VERIFIED via the F-RG-2 platform path; `(c)`/`(n)` semantics byte-unchanged (extend `test_frg2_s8_conflict_marker_semantics_untouched` pattern) | preservation (green) |

Additional required pins per nov16task §2: no fabricated versions or
fingerprints (UNRESOLVED edges mint none — reuse the established
fingerprint-violation counters), direct/transitive classification
unchanged (depth-1 rule), oracle completeness (every real line classified;
no silently-skipped lines — the skip-orphan sentinel from F-RG-2 stays).

## 5. Mandatory gate list on authorization (proposal §4 + nov16task §5)

gradle suite + new matrix; oracle two-direction (real-derived);
mockito-core exact reconciliation 103/103; micrometer-core exact oracle
agreement (exit 0, modulo-delta eliminated); CDX/SPDX zero-leak both
projects; dependency-join npm-only invariant; W1 43/43; npm byte-stability
`67e638d8`; full regression with failure identities byte-identical
(`f62c7e25`); ReDoS 25/25. Commit locally only after ALL gates pass;
single implementation commit; then STOP for independent review — no
integration, no push.

## 6. Risks carried into implementation (proposal §4, unchanged)

- The `conflict_resolved` + `subtree_elided` qualifier combination on one
  edge is new — payload consumers must tolerate it (disclose in the
  report; no consumer currently filters on qualifier combinations).
- micrometer's platform+elision combos must remain on the F-RG-2 path
  (matrix #8 pins this).
- Branch-name discrepancy (§3 above) — resolve on authorization.

## 7. Gate outcome

**READY_FOR_AUTHORIZATION.** Everything that can be prepared without
implementation has been prepared and evidenced. Implementation, review,
and integration remain separate approvals per the standing boundaries.
