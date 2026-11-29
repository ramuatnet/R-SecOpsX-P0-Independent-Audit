# R2.6.1 Final Independent Technical Review
## Gradle `(n)` Marker Remediation · Read-Only Verification · 2026-11-15

**Verdict: `ACCEPTED_WITH_DISCLOSED_LIMITATIONS` — remediation technically correct, regression-safe and reproducible; **safe to fast-forward** into `feature/r2-multiecosystem-graph` (integration itself remains approval-gated and is NOT performed).** One Medium pre-existing latent finding (F-R1, `(c)` semantics) is registered as a follow-up and does not block integration of this commit.

Every section distinguishes **[VERIFIED]** (independently reproduced by this review) from **[INHERITED]** (delivery claim inspected).

---

## 1. Executive verdict

The bounded `(n)` remediation does exactly what it claims: a Gradle `(n)` node no longer carries a resolved version, the contract's own downgrade rule classifies touching edges UNRESOLVED, no fingerprint is minted, and both parent-side and child-side cases are covered. The defect was reproduced at the pre-fix commit, all 8 new tests were independently confirmed red against a materialized pre-fix module, the oracle is genuinely independent (no extractor import; rejects the pre-fix payload) and the full regression at the committed state reconciles exactly (5,009 + 8 = 5,017; identities 27/27 byte-identical). One **new review finding (F-R1, Medium, latent, pre-existing since R2.2)**: the `(c)` marker's behavior contradicts Gradle's own documentation — documented below, not fixed (read-only mandate).

## 2. Repository integrity [VERIFIED]

| Check | Result |
|---|---|
| Branch / HEAD | `fix/r261-gradle-n-marker` @ `6dc55661daa8eaf69365076ea1d9ddd7a3e8bed7` == expected |
| Parent / ancestry | direct parent `cc28ddb8562563ca…`; `git rev-list --count cc28ddb..HEAD` = **1** (exactly the authorized commit; no extra commits) |
| Changed-file inventory | **exactly the 3 authorized files** (`analysis/lock_graph/gradle.py` 90±, `tests/test_lock_graph_gradle.py` +122, `tools/oracle_gradle.py` 105±; +275/−42) — no discrepancies |
| R2 feature branch | `feature/r2-multiecosystem-graph` still at `cc28ddb8562563ca…` (pre-integration, untouched) |
| R1 tag | `r1-validated-20261112` → `c350b0711c277bf4a08f81c3081234d13f48cbae` intact |
| Working tree | tracked diff = `data/.vuln_cache.json` only (pre-existing runtime cache); pre-existing untracked preserved; no unexpected commits/branches/merges; **0 remote-tracking refs** for the feature/fix branches (never pushed) |

## 3. Root-cause verification [VERIFIED]

Pre-fix `gradle.py:78` (`git show cc28ddb:analysis/lock_graph/gradle.py`):
`body = re.sub(r"\s*\([nc]\)\s*$", "", body)` stripped `(n)` together with
`(c)` and treated the printed (requested) version as resolved. Reproduced
at HEAD-pre-fix during R2.6.1 (`r26_1/logs/phaseA_repro_head.txt`:
`gd-c@3.0.0 → gd-d@4.0.0 VERIFIED`, fingerprint `sha256:77fe1926…`) and
re-confirmed in this review via the materialized pre-fix module (§5).

## 4. `(n)` / `(c)` semantic review [VERIFIED against external documentation]

**External evidence:** Gradle User Manual, "Viewing and debugging
dependencies" (docs.gradle.org/current/userguide/viewing_debugging_dependencies.html),
fetched during this review:

- **`(n)`** — "Marks **a dependency or dependency configuration that
  cannot be resolved**." → the remediation's treatment (no resolved
  version; UNRESOLVED + `GRADLE_VERSION_NOT_RESOLVED`; never promoted;
  no fingerprint) **matches the documented semantics**. Scope note: the
  documented meaning also covers unresolvable *configurations*; a
  configuration-header `(n)` lands on the column-0 header path in the
  extractor (never a node), so no edge semantics are affected.
- **`(c)`** — "**This element is a dependency constraint, not a
  dependency** … look for the matching dependency elsewhere in the
  tree." → **finding F-R1 (§12)**: the implementation emits a VERIFIED
  edge at the constraint's printed version for `(c)` lines, which the
  documentation does NOT support as a resolved in-use dependency. This
  is **pre-existing R2.2 behavior** (R2.6.1 only added the
  `constraint_selected` qualifier and did not change the
  classification), latent (no real Gradle corpus), and documented — not
  fixed (read-only mandate).
- **`-> X`** — conflict resolution with the selected version: VERIFIED
  at X is externally correct ✓. **`(*)`** — repeated subtree, edge kept ✓
  (consistent with the docs' "repeated occurrences of a transitive
  dependency subtree").

Implementation review (`_parse_node`, `extract`, edge construction,
status, confidence, fingerprints, tallies) [VERIFIED by reading the
committed code and by behavior probes]:

- `(n)`: `not_resolved` detected before stripping; node version emptied;
  requested version disclosed as `requested_version` (child side) or
  `parent_requested_version` (parent side); `resolution_status=
  GRADLE_VERSION_NOT_RESOLVED`; contract auto-downgrade (empty version →
  no purl → UNRESOLVED — **no new confidence levels, contract untouched**);
  no fingerprint minted (contract mints only for VERIFIED). Parent-side
  and child-side `(n)` both covered (dedicated tests + oracle fixture).
- `(c)`: `constraint_selected` disclosure added; classification unchanged
  from R2.2 (see F-R1). Not confused with the requested version (the
  printed version is used verbatim; no `->` interaction introduced).
- Tallies: `not_resolved_markers` disclosed in the envelope tallies ✓;
  dedupe key includes confidence so UNRESOLVED and VERIFIED edges to the
  same identity cannot merge ✓.

## 5. Test-by-test reconciliation [VERIFIED]

Method: the pre-fix module was materialized from git (`git show
cc28ddb:analysis/lock_graph/gradle.py`) to a temp directory **outside the
repo** and each new test's scenario was re-executed against it
(`r26_1_review/logs/review_prefix_per_test.txt`) — an independent
re-derivation, not a copy of the delivery claim. Post-fix: pytest at
`6dc5566` → **20 passed / 0 failed** (`0.25s`).

| # | Test | Scenario | Class | Pre-fix (this review) | Post-fix |
|---|---|---|---|---|---|
| 1 | `test_n_marker_child_is_unresolved_not_verified` | `(n)` child → UNRESOLVED + status + qualifier | negative | **FAIL** | PASS |
| 2 | `test_n_marker_requested_version_never_promoted` | requested ≠ resolved | negative | **FAIL** | PASS |
| 3 | `test_n_marker_parent_is_unresolved_not_invented` | `(n)` parent side | negative | **FAIL** | PASS |
| 4 | `test_n_marker_edge_mints_no_fingerprint` | no fingerprint on unresolved | negative | **FAIL** | PASS |
| 5 | `test_resolved_sibling_in_same_tree_stays_verified` | resolved edges unchanged around `(n)` | preservation (defect-polluted pre-fix) | **FAIL** | PASS |
| 6 | `test_c_marker_constraint_selected_is_resolved_and_disclosed` | `(c)` VERIFIED + qualifier | negative (disclosure) | **FAIL** | PASS |
| 7 | `test_not_resolved_markers_are_tallied` | tally disclosure | disclosure | **FAIL** (KeyError) | PASS |
| 8 | `test_versionless_node_is_disclosed_not_verified` | missing `->` selection | negative | **FAIL** | PASS |

**Pre-fix: 8 failed / 12 passed — confirmed** (8/8 new tests red; the 12
pre-existing tests pass and are the preservation layer). **Post-fix:
20 passed / 0 failed — confirmed.** The delivery report's honest
accounting ("do not claim every new test was red") holds trivially here:
all 8 were red.

**Coverage mapping (mandate §5 items 1–10):** normal resolved ✓
(pre-existing + T5) · conflict-selected ✓ (pre-existing
`test_conflict_resolution_uses_selected_version`) · `(n)` parent ✓ (T3) ·
`(n)` child ✓ (T1/T2/T4) · missing selected version ✓ (T8) · missing
arrow selection ✓ (T8; bare `->` handled by the arrow regex) · malformed
input ✓ (pre-existing `test_malformed_output_is_disclosed_not_fatal`) ·
missing parent identity ✓ (pre-existing
`test_project_references_skipped_and_counted`) · ambiguous child
identity — Gradle's tier is resolved evidence; the unresolved analog is
the `(n)` class (documented; no AMBIGUOUS exists in this tier) · existing
valid relationships ✓ (T5 + pre-existing RUNTIME tests).
**Missing cases (identified, NOT implemented):** (a) `(n)` on a
configuration header (documented Gradle semantics; currently lands on the
header path — untested); (b) `(c)`-line subtree content (reason lines
under a constraint entry — untested how they parse); (c) `(c)` combined
with `->`. All are F-R1-adjacent and belong with the F-R1 follow-up.

## 6. Oracle independence assessment [VERIFIED]

- **No extractor import:** `tools/oracle_gradle.py` imports only
  json/re/sys/pathlib (verified by inspection; the module docstring
  documents the R2.6.1 independence requirement). Structurally different
  algorithm: parent-pointer array + 5-char decoration consumption vs the
  extractor's depth formula + stack.
- **Does not share the defective interpretation:** the oracle's
  `parse_node` independently detects `(n)` and models it as
  no-resolved-version, derived from the (external) documented semantics.
- **Detects invented / missing / confidence mismatches:** VERIFIED and
  (n)-class UNRESOLVED identity sets compared separately; an (n) identity
  emitted VERIFIED is flagged as a confidence mismatch; project-parent
  UNRESOLVED counted separately from (n)-class.
- **Reproductions (exact commands + exits):**
  - `python -I tools/oracle_gradle.py audit_output/r26_1/oracle_fixtures/comprehensive.txt audit_output/r26_1/oracle_fixtures/comprehensive_edges.json` → **exit 0, PASS** (4V+3U, 0 wrong/missing/mismatch) — `r26_1_review/logs/review_oracle_postfix.txt`
  - `python -I tools/oracle_gradle.py audit_output/r26/synthetic_tree/services/java/gradle-dependencies.txt audit_output/r26/results/scan_w1_synthetic_run2/clean_report.json` → **exit 1, FAIL** — the PRE-FIX W1 payload is rejected: `WRONG (VERIFIED): 1 [(gd-c,3.0.0,gd-d,4.0.0)]`, `MISSING ((n) UNRESOLVED): 1` — `r26_1_review/logs/review_oracle_prefix.txt`
- **Fingerprint/confidence placement:** VERIFIED fingerprints unique
  (4/4), UNRESOLVED mint none (`r26_1_review/logs/review_byte_stability_determinism.txt`).

## 7. Full-pipeline validation [VERIFIED]

Post-fix synthetic re-scan (`r26_1/logs/postfix_synthetic_rescan.log`,
exit 0) + W1 independent expected-graph comparison
(`r26_1/logs/postfix_w1_check.log`): **43 expected / 43 actual / 43
correct / 0 wrong / 0 missing / 0 invented** (GRADLE_DEPENDENCIES 2/2
correct, 1 UNRESOLVED). The W1 checker compares **exact edge identities**
against a hand-authored expected graph — not aggregate counts.

Coverage: parent-side `(n)` ✓ (gd-c is the unresolved parent of gd-d in
the W1 tree); child-side `(n)` ✓ (unit tests + oracle comprehensive
fixture `gd-a→gd-c`); valid resolved edge ✓; conflict-selected ✓ (unit
test); unresolved version ✓; parent-child identity ✓ (purls in contract
tests); confidence classification ✓; downstream serialization ✓ (below).

**Downstream VERIFIED-only behavior [VERIFIED]:**
- CycloneDX `reporting/cyclonedx_export.py:584`: VERIFIED gate — the
  post-fix payload's CDX contains **zero** gradle dependency entries (the
  only gradle VERIFIED edge pre-fix is now UNRESOLVED) → no fabricated
  relationship serialized.
- SPDX `reporting/spdx_export.py:433+`: same gate — **zero** gradle
  relationships in the post-fix SPDX.
- Join `scanner/dependency_intelligence.py`: VERIFIED-only index; the
  UNRESOLVED edge cannot mint any parent.
- No unresolved edge becomes a fabricated VERIFIED relationship anywhere
  downstream ✓.

## 8. Regression verification [INDEPENDENTLY REPRODUCED at the committed state]

`python -m pytest tests/ -q --tb=no -rf` at `6dc5566`
(`r26_1_review/logs/review_full_regression.log`):
**27 failed / 5,017 passed / 67 skipped (18:02).**

- Eight-test increase reconciles exactly: 5,009 + 8 = 5,017 ✓
- Failure identities: normalized diff vs
  `audit_output/logs/task6_failure_ids.txt` **EMPTY — 27/27
  byte-identical** (`f62c7e25d16a9839`) ✓ (`r26_1_review/logs/review_failure_ids_norm.txt`)
- No new identities; no baseline disappearance ✓
- npm byte-stability: double-run identical; canonical vs stored R2.3
  artifact **67e638d8** (1928 edges) ✓
- FND-03: gradle span usage untouched; the 4 span-layer failures are the
  registered baseline identities ✓
- Gradle determinism + fingerprint uniqueness + UNRESOLVED-no-fingerprint:
  verified (`review_byte_stability_determinism.txt`) ✓
- Ecosystem compatibility: covered by the identity diff + the 21-module
  gate batch from the delivery phase (354 passed, [INHERITED] here — the
  11 lock-graph suites are inside the full suite re-run) ✓

## 9. Real-evidence limitation [VERIFIED]

- `gradle` CLI: absent (not on PATH) ✓
- `~/.gradle/wrapper/dists`: **does not exist**; no `/c/Gradle`; no other
  local distribution found ✓
- Wrapper present: `spring-petclinic/gradlew` (+ `gradle-wrapper.jar`,
  distributionUrl `gradle-9.5.1-bin.zip`); JDK 21 present ✓
- Running the wrapper would download a distribution (installation) and
  execute dependency resolution against the benchmark project — both
  outside this review's authority. **`REAL_GRADLE_EVIDENCE_NOT_ESTABLISHED`**
  stands; no real-world Gradle validation is claimed; the future command
  remains recorded in `R2_6_1_ORACLE_VALIDATION.md` §4.

## 10. Downstream compatibility [VERIFIED]

Join, CycloneDX, SPDX verified VERIFIED-only (§7). Excel parent rendering
consumes the join (not raw edges) — unchanged. The `(c)` qualifier addition
does not affect fingerprints (qualifiers are not part of
`contract.edge_fingerprint`'s five identity fields — verified in
`contract.py:54-66`).

## 11. Findings and severity

| ID | Finding | File:line | Severity | Blocks integration? |
|---|---|---|---|---|
| **F-R1** | `(c)` lines emit VERIFIED edges at the constraint's printed version, contradicting Gradle's documented semantics ("dependency constraint, **not a dependency**; look for the matching dependency elsewhere") — phantom component and fabricated parent→constraint relationships possible on real trees. **Pre-existing since R2.2** (classification unchanged by R2.6.1, which added the `constraint_selected` qualifier); latent (no real Gradle corpus scanned; GAP-R2-08). Test `test_c_marker_constraint_selected_is_resolved_and_disclosed` pins the per-docs incorrect classification. | `analysis/lock_graph/gradle.py` (`_parse_node`/`extract` edge build) | **Medium (latent)** | **No** — no regression, pre-existing behavior, disclosed; belongs in a bounded follow-up (e.g. R2.6.2: constraint entries → disclosed non-dependency lines / UNRESOLVED + tally + test correction), separate approval |
| F-R2 | W1 synthetic tree exercises parent-side `(n)` only; child-side `(n)` is covered by unit tests + oracle fixture but not by the full-pipeline fixture | `audit_output/r26/synthetic_tree/services/java/gradle-dependencies.txt` | **Info** | No — unit + oracle coverage exists; optionally extend the fixture in the F-R1 follow-up |
| F-R3 | `(n)` documented meaning also covers unresolvable *configurations*; configuration-header `(n)` is untested (lands on the header path, no edge semantics affected) | `analysis/lock_graph/gradle.py` (`_split_decorations`) | **Info** | No |
| F-R4 | `REAL_GRADLE_EVIDENCE_NOT_ESTABLISHED` stands (no local distribution; wrapper download approval-gated) | — | Medium (evidence, accepted) | No — disclosed |

No Critical or High findings. No defect introduced by R2.6.1 was found.

## 12. Integration recommendation

**The remediation is SAFE TO FAST-FORWARD** into
`feature/r2-multiecosystem-graph` @ `cc28ddb`: single authorized commit,
direct parent, exactly the 3 authorized files, zero regression deltas,
byte-identical failure identities, npm stability unchanged, downstream
consumers verified VERIFIED-only. **A positive verdict does not itself
authorize integration** — FF integration requires the user's explicit
approval (as does real-evidence generation and the F-R1 follow-up).

## 13. Outstanding risks

1. F-R1 `(c)` semantics (Medium, latent) — bounded follow-up required
   before any real Gradle evidence is trusted for constraint-bearing
   trees; recommend bundling with the real-Gradle evidence task.
2. `REAL_GRADLE_EVIDENCE_NOT_ESTABLISHED` (evidence tier unchanged).
3. GAP-R2-08 prerequisite unchanged (CLI/toolchain availability).

## 14. Evidence index

| Evidence | Path / command | Result |
|---|---|---|
| Integrity | git inspections (§2) | all expected refs verified |
| Pre-fix per-test reproduction | temp pre-fix module harness → `r26_1_review/logs/review_prefix_per_test.txt` | 8/8 red |
| Post-fix suite | `pytest tests/test_lock_graph_gradle.py -q` | 20 passed |
| Oracle post-fix | exit 0 PASS → `r26_1_review/logs/review_oracle_postfix.txt` | PASS |
| Oracle pre-fix rejection | exit 1 FAIL → `r26_1_review/logs/review_oracle_prefix.txt` | defect flagged |
| Downstream leak check | payload inspection (§7) | 0 gradle CDX/SPDX entries; join clean |
| Full regression at 6dc5566 | `r26_1_review/logs/review_full_regression.log` | 27/5,017/67 |
| Identity diff | `r26_1_review/logs/review_failure_ids_norm.txt` | 27/27 identical (f62c7e25) |
| Byte-stability/determinism | `r26_1_review/logs/review_byte_stability_determinism.txt` | 67e638d8; deterministic |
| Gradle docs | docs.gradle.org/userguide/viewing_debugging_dependencies.html (fetched) | (n)/(c)/(*)

### Completion confirmation

Review file exists ✓ · all findings carry evidence references ✓ ·
working tree has no unintended changes (only the pre-existing runtime
cache + audit artifacts) ✓ · all original commits and branches intact ✓.

**Stopping. `fix/r261-gradle-n-marker` is NOT integrated, NOT pushed. R3 not started.**
