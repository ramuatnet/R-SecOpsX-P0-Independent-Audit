# R2.6.1 — Bounded Gradle `(n)` Resolution Remediation · DELIVERY REPORT

**Date:** 2026-11-15 · **Branch:** `fix/r261-gradle-n-marker` (from `cc28ddb8562563ca`, single bounded commit; **not merged** — integration requires separate approval)
**Final status: `ACCEPTED_WITH_DISCLOSED_LIMITATIONS`** (real-corpus Gradle evidence remains deferred — Phase G; all acceptance gates pass).

---

## 1. Defect and reproduction (Phase A) [VERIFIED at HEAD `cc28ddb`]

- **Location:** `analysis/lock_graph/gradle.py:78`, `_parse_node()`:
  `body = re.sub(r"\s*\([nc]\)\s*$", "", body)` stripped BOTH the `(c)`
  (constraint-selected) and `(n)` (not-resolved) markers and treated the
  printed (requested) version as resolved.
- **Reproduction at HEAD** (`r26_1/logs/phaseA_repro_head.txt`): fixture
  line `+--- org.gradle.test:gd-c:3.0.0 (n)` with child
  `gd-d:4.0.0` produced
  `gd-c@3.0.0 -> gd-d@4.0.0 | VERIFIED | fingerprint sha256:77fe1926…` —
  a fabricated VERIFIED relationship at a version Gradle did not resolve.
  Matches the R2 final closure audit §5 finding exactly.
- **Consumers audited (all VERIFIED-only, so the fix is safe and
  complete):** CycloneDX export `reporting/cyclonedx_export.py:572-584`
  (serializes VERIFIED edges only), SPDX export
  `reporting/spdx_export.py:433+` (VERIFIED-only DEPENDS_ON), join
  `scanner/dependency_intelligence.py` (VERIFIED-only index).
- **Existing tests/oracle:** the 12 pre-existing Gradle tests contained NO
  `(n)`/`(c)` cases (no test pinned the defect); the R2.2 oracle
  (`tools/oracle_gradle.py:57`) **shared the same stripping assumption** —
  the exact shared-assumption failure the closure audit warned about — so
  the oracle was rewritten independently (Phase E).

## 2. Corrected evidence semantics (Phase B)

Documented in the `gradle.py` module docstring and implemented as:

| Gradle output | Meaning | Post-fix handling |
|---|---|---|
| `g:a:V` | resolved at V | VERIFIED at V (unchanged) |
| `g:a:R -> S` | conflict: R requested, S selected/resolved | VERIFIED at S; `requested_version=R`, `conflict_resolved=true` (unchanged) |
| `g:a:R -> ` (no selection) | requested, never resolved | **UNRESOLVED**; `requested_version=R`; `GRADLE_VERSION_NOT_RESOLVED` |
| `g:a:V (n)` | V requested but NOT resolved | **UNRESOLVED** with `child_version=""`; `requested_version=V`; `GRADLE_VERSION_NOT_RESOLVED`; no fingerprint (contract) — wherever the node sits: child **or** parent (`parent_requested_version`) |
| `g:a:V (c)` | V selected by a dependency constraint, IS in use | VERIFIED at V; NEW `constraint_selected=true` disclosure |
| `g:a:V (*)` | subtree elided, V resolved | VERIFIED at V (unchanged) |
| `project :m` | no registry identity | UNRESOLVED `PROJECT_PARENT_UNSUPPORTED` (unchanged) |
| unparseable | malformed | `EXTRACTION_ERROR` disclosed (unchanged) |

Semantics verified against Gradle's documented `gradle dependencies`
output: `(n)` = "not resolved" (requested version conflicted away), `(c)`
= "version selected by constraint" (the printed version is in use) — the
markers are distinct and no longer share one code path.

Requirement mapping (mandate §4): 1 requested-never-promoted ✓ (version
emptied) · 2 no fabricated VERIFIED ✓ (contract auto-downgrade: no
resolved version → no purl → UNRESOLVED) · 3 conflict-selected VERIFIED
only when established ✓ (`-> S` and `(c)` both carry Gradle-established
selections) · 4 UNRESOLVED/AMBIGUOUS per contract ✓ (no new confidence
levels; contract untouched) · 5 child identity preserved ✓ (names kept,
requested versions disclosed) · 6 disclosure ✓ (resolution_status +
`not_resolved_markers` tally) · 7 identity/provenance/fingerprint
contracts intact ✓ (fingerprints mint only for VERIFIED, per contract).

## 3. Red-first tests (Phase C)

8 tests added to `tests/test_lock_graph_gradle.py` (dedicated section
"R2.6.1: Gradle (n)/(c) marker evidence semantics"); **no existing test
was modified** (the 12 pre-existing tests contained no marker cases).

| # | Test | Class | Pre-fix | Post-fix |
|---|---|---|---|---|
| 1 | `test_n_marker_child_is_unresolved_not_verified` | negative | **FAIL** | PASS |
| 2 | `test_n_marker_requested_version_never_promoted` | negative | **FAIL** | PASS |
| 3 | `test_n_marker_parent_is_unresolved_not_invented` | negative | **FAIL** | PASS |
| 4 | `test_n_marker_edge_mints_no_fingerprint` | negative | **FAIL** | PASS |
| 5 | `test_resolved_sibling_in_same_tree_stays_verified` | preservation+defect | **FAIL** (pre-fix defect edge polluted the VERIFIED set) | PASS |
| 6 | `test_c_marker_constraint_selected_is_resolved_and_disclosed` | negative (disclosure) | **FAIL** | PASS |
| 7 | `test_not_resolved_markers_are_tallied` | disclosure | **FAIL** (KeyError on absent tally) | PASS |
| 8 | `test_versionless_node_is_disclosed_not_verified` (missing `->` selection) | negative | **FAIL** | PASS |

**Actual pre-fix result: 8 failed / 12 passed** (`pytest tests/test_lock_graph_gradle.py -q --tb=no -rf` at HEAD `cc28ddb` — every new test red; none is a silently-passing preservation test; preservation of existing behavior is covered by the 12 pre-existing tests). **Post-fix: 20/20.**

Compatibility scenarios (mandate §5 items 12–16) are pinned by the
existing committed suites — Maven, npm, Yarn, pnpm, Poetry, uv, Go,
Cargo, Ruby, NuGet lock-graph suites plus join/CDX/FND-03 — all re-run
green post-fix (Phase F, 354 passed; see the regression report).

## 4. Minimal implementation (Phase D)

**Changed files (complete change set):**
- `analysis/lock_graph/gradle.py` — `_parse_node()` (marker detection,
  requested-vs-resolved distinction, missing-selection handling), edge
  construction (child/parent requested-version qualifiers,
  `GRADLE_VERSION_NOT_RESOLVED` status, tally), module docstring.
  +90/-lines diff.
- `tests/test_lock_graph_gradle.py` — +122 lines (8 new tests).
- `tools/oracle_gradle.py` — independent oracle rewrite (Phase E).

**Unchanged (scope discipline):** shared graph contract (`contract.py`),
npm engine/adapter, dependency join, PURL authority, every other
ecosystem extractor, RCMSP/vulnerability logic, reporting/exporters, all
fixtures. No new dependencies. FND-03 span usage untouched (WINDOW_
imports unchanged; span suite unchanged).

## 5. Independent oracle validation (Phase E)

`tools/oracle_gradle.py` rewritten with **independently derived** `(n)`
semantics (module docstring documents the derivation; the R2.2 oracle's
shared assumption is explicitly called out). Comparison classes: VERIFIED
wrong/missing, (n)-class UNRESOLVED wrong/missing, confidence mismatches
((n) identity emitted VERIFIED), plus project-parent UNRESOLVED counted
separately.

| Run | Command | Result |
|---|---|---|
| Comprehensive post-fix fixture (11 scenarios: resolved, (n)-child, (n)-parent, `(c)`, conflict `->`, missing `->` selection, `(*)` elision, multi-config, parent-child identity, status disclosure, tallies) | `python -I tools/oracle_gradle.py r26_1/oracle_fixtures/comprehensive.txt r26_1/oracle_fixtures/comprehensive_edges.json` | **PASS (exit 0)**: 4/4 expected VERIFIED, 3/3 expected (n)-UNRESOLVED, 0 wrong, 0 missing, 0 confidence mismatches (`r26_1/logs/phaseE_oracle_postfix.txt`) |
| **Oracle sensitivity vs the PRE-FIX W1 payload** (proves the oracle no longer shares the old assumption) | `python -I tools/oracle_gradle.py r26/synthetic_tree/services/java/gradle-dependencies.txt r26/results/scan_w1_synthetic_run2/clean_report.json` | **FAIL (exit 1) exactly as it must**: the pre-fix defect edge `gd-c@3.0.0→gd-d@4.0.0` flagged WRONG-VERIFIED; the (n)-class UNRESOLVED disclosure flagged MISSING (`r26_1/logs/phaseE_oracle_prefix_sensitivity.txt`) |
| Malformed input | existing unit test `test_malformed_output_is_disclosed_not_fatal` | PASS (extractor discloses `EXTRACTION_ERROR`; the oracle's scope is valid-tree comparison) |
| Ambiguity class | Gradle's tier is resolved evidence — the unresolved/ambiguous analog IS the `(n)` class (disclosed above); no AMBIGUOUS edges exist in this tier by design | documented |

Full per-scenario report: `R2_6_1_ORACLE_VALIDATION.md`.

## 6. Full-pipeline confirmation (post-fix)

Re-scan of the R2.6 synthetic tree through `python main.py` (post-fix):
the defect edge is now
`gd-c ∅ -> gd-d 4.0.0 | UNRESOLVED | GRADLE_VERSION_NOT_RESOLVED`
(`r26_1/logs/postfix_synthetic_rescan.log`), and the W1 independent
expected-graph comparison — the very check that exposed F-1 — now reports
**43 expected / 43 actual / 43 correct / 0 wrong / 0 missing / 0 invented
(GRADLE_DEPENDENCIES 2/2 correct, 1 UNRESOLVED)**
(`r26_1/logs/postfix_w1_check.log`). The closure-audit exception is
remediated end-to-end.

## 7. Known limitations

1. **Real-corpus Gradle evidence remains deferred** (Phase G): no
   `gradle` CLI in the environment; the spring-petclinic wrapper
   (`gradlew`, distributionUrl `gradle-9.5.1`) + JDK 21 exist, but running
   the wrapper downloads a Gradle distribution and resolves dependencies
   online — an installation action requiring explicit approval. Fixture
   validation stays explicitly labelled SYNTHETIC; **no real-world Gradle
   validation is claimed**. Exact future command recorded in
   `R2_6_1_ORACLE_VALIDATION.md` §3.
2. The `(c)` marker now emits an additional disclosure qualifier — this
   changes Gradle edge payloads for constraint-selected lines (disclosed;
   fingerprints unchanged, as qualifiers do not participate in the
   fingerprint identity per `contract.edge_fingerprint`).
3. `-> ` with a missing selected version is treated per the (n)
   semantics; real Gradle never prints this form — defensive only.

## 8. Acceptance decision

All mandate completion criteria met: defect reproduced ✓ · red-first
tests demonstrate it (8/8 red) ✓ · bounded correction implemented
(gradle.py only + its test module + its oracle) ✓ · all new tests pass
(20/20) ✓ · independent oracle passes (and rejects the pre-fix
behavior) ✓ · full-regression failure identities reconciled ✓ (see
`R2_6_1_REGRESSION_REPORT.md`) · npm byte-stability preserved ✓ ·
FND-03 confirmed ✓ · deliverables written ✓ · working tree preserved ✓ ·
no unrelated functionality modified ✓.

**Final status: `ACCEPTED_WITH_DISCLOSED_LIMITATIONS`** — the single
limitation is the deferred real-corpus Gradle evidence (approval-gated
wrapper download), which does not affect the correctness of the
remediation itself.

Stopping here: the remediation branch `fix/r261-gradle-n-marker` carries
one bounded commit and is NOT merged. R3 / production integration /
push await explicit approval.
