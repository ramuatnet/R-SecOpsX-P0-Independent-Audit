# F-RG-1 Remediation Proposal — conflict-resolution + elision combo (`requested -> selected (*)`)

**Prepared by:** independent review task (2026-11-15) · **Status: PROPOSAL ONLY — NOT IMPLEMENTED, NOT AUTHORIZED**
**Priority: 2** (execute after F-RG-2, which introduces the shared marker-strip helper).
**Basis:** `REAL_GRADLE_INDEPENDENT_REVIEW.md` finding F-RG-1 (confirmed by minimal-fixture reproduction); evidence `fr3_review/logs/rg_repro.txt` (§3), `real_gradle/mockito/gradle_edges.json`, `logs/oracle_mockito.txt`.

---

## 1. Defect statement (confirmed)

Real line (mockito-core, 2 occurrences of this shape across configurations):

```
|    \--- com.google.guava:guava:32.1.3-jre -> 33.4.0-jre (*)
```

— a conflict resolution **and** a subtree-elision marker on the same node. In `analysis/lock_graph/gradle.py::_parse_node`, the conflict path captures the selected version **including the trailing `(*)`** (`"33.4.0-jre (*)"`), which then fails the clean-version test → the edge is emitted **UNRESOLVED** (empty `resolution_status`, **no fingerprint**) instead of **VERIFIED** with the selected version `33.4.0-jre`.

Minimal-fixture reproduction (baseline extractor code, `rg_repro.txt` §3):

```
extractor: child_version='33.4.0-jre (*)'  confidence=UNRESOLVED  status=''  fp=False
oracle:    expected VERIFIED ('com.google.auto:auto-common','1.2.2','com.google.guava:guava','33.4.0-jre (*)')
```

**Measured impact (real sample):** 2 of 106 mockito-core edges (1.9%) — a disclosure-only undercount (0 WRONG; the failure direction is false-UNRESOLVED, never false-VERIFIED).

**O-RG-1 (paired defect):** the oracle's `parse_node` strips `(*)` from the **left** body only, after the arrow regex has already captured the selected side — so the oracle's expected identity carries `'33.4.0-jre (*)'` too. Count-wise the reported comparison is unaffected (2 MISSING regardless of marker presence, 0 WRONG), but the tuple artifact must be fixed **in the same task** or a corrected extractor (clean `33.4.0-jre`, VERIFIED) would compare against the oracle's marker-carrying expectation and flip the mismatch into a false WRONG — the R2.6.2 lesson (extractor and oracle must not share the defect, and must not mismatch by artifact either).

## 2. Semantics definition (proposed)

A trailing `(*)` after the selected version is the subtree-elision marker: **the edge is real and kept** (existing `subtree_elided` qualifier semantics, Gradle userguide). The selected version is the resolved identity. Therefore, after the arrow cut:

1. Strip a trailing `(*)` from the selected version string.
2. Classify on the clean version: non-empty ⇒ resolved ⇒ **VERIFIED** with `conflict_resolved` + `subtree_elided` qualifiers and the identity-stable fingerprint.
3. `-> ` empty (nothing after the arrow) keeps the existing `(n)`-class semantics (already implemented).
4. `(*)` **before** the arrow (requested side) — already handled by the existing left-side strip; add a regression-preservation test.
5. Unknown markers after the arrow (anything except `(*)`/`(n)`) remain strict-unparseable (node-level; file-level policy per F-RG-2 proposal §5).

## 3. Red-first test matrix (proposed, `tests/test_lock_graph_gradle.py`)

Fixtures verbatim from the preserved mockito-core report:

| # | Scenario | Red pre-fix |
|---|---|---|
| 1 | `\--- guava:32.1.3-jre -> 33.4.0-jre (*)` → VERIFIED, clean `child_version="33.4.0-jre"`, `conflict_resolved` + `subtree_elided` qualifiers, fingerprint minted | YES (UNRESOLVED, marker-contaminated version) |
| 2 | same via `+---` decoration (the auto-common occurrence) | YES |
| 3 | oracle (corrected) expects the clean VERIFIED identity; two-direction proof: pre-fix payload REJECTED (exit 1 — an (n)-class/UNRESOLVED emission where VERIFIED expected), post-fix ACCEPTED (exit 0) | YES (oracle side currently expects the marker-carrying tuple — O-RG-1) |
| 4 | marker on the LEFT side only (`guava:33.4.0-jre (*)` depth-1) → direct-declaration accounting unchanged | no (preservation) |
| 5 | plain conflict without marker (`-> 33.4.0-jre`) → VERIFIED unchanged | no (preservation) |
| 6 | plain elision without conflict (`guava:33.4.0-jre (*)`) → subtree_elided VERIFIED unchanged (existing behaviour) | no (preservation) |
| 7 | full mockito-core report end-to-end: 103 VERIFIED (101 + 2), 0 WRONG / 0 MISSING vs corrected oracle | YES |

## 4. Change bounds and gates

- **Files:** `analysis/lock_graph/gradle.py` (selected-side marker strip in the conflict path), `tools/oracle_gradle.py` (selected-side strip — O-RG-1), `tests/test_lock_graph_gradle.py` (matrix). No other file.
- **Branch:** `fix/rg1-conflict-elision-marker` from the baseline **carrying F-RG-2** (or from the then-current integrated baseline if F-RG-2 has landed); single implementation commit after all gates pass.
- **Gates:** gradle suite + new tests; oracle two-direction (real-derived fixtures); real-file end-to-end (mockito-core 103/103 exact reconciliation against the corrected oracle; micrometer-core stays green from F-RG-2); downstream zero-leak; full regression identities byte-identical (`f62c7e25`); npm byte-stability `67e638d8`; W1 43/43.
- **Rollback:** single `git revert`; no format migration.
- **Risks:** qualifier combination (`conflict_resolved` + `subtree_elided` on one edge) is new — payload consumers must tolerate it (disclose); micrometer's `kotlin-stdlib-jdk8 -> 2.4.21 (*)` line exercises F-RG-2+F-RG-1 composition — explicitly covered by F-RG-2 matrix #3.

---

**This proposal does NOT authorize implementation.** A separate explicit authorization is required, per the standing approval boundaries.
