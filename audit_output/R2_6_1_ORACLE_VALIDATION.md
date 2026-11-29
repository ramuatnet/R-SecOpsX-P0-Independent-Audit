# R2.6.1 — Independent Oracle Validation

**Date:** 2026-11-15 · Oracle: `tools/oracle_gradle.py` (R2.6.1 rewrite)

## 1. Independence statement

The R2.2 oracle shared the extractor's `(n)`-stripping assumption
(`tools/oracle_gradle.py:57` carried the identical
`re.sub(r"\s*\([nc]\)\s*$", "", body)`) — precisely the shared-assumption
failure the R2 final closure audit warned against. The R2.6.1 oracle
**re-derives the marker semantics independently**: it maintains a
parent-pointer array (vs the extractor's formula+stack), derives depth by
consuming 5-character decoration groups (vs the extractor's depth
formula), and models `(n)` as a NO-RESOLVED-VERSION state derived from
Gradle's documented output semantics — not from the extractor's code.

## 2. Validation matrix (mandate §7)

| # | Scenario | Oracle expectation | Extractor result | Agreement |
|---|---|---|---|---|
| 1 | Normal resolved edges | VERIFIED (pn, pv, cn, cv) | 4 VERIFIED with fingerprints | ✓ |
| 2 | `(n)` unresolved (child side) | UNRESOLVED (pn, pv, cn, **""**) | `gd-a→gd-c` UNRESOLVED, `requested_version=3.0.0`, `GRADLE_VERSION_NOT_RESOLVED` | ✓ |
| 3 | `(c)` constraint-selected | VERIFIED at the printed version | `gd-b→gd-constrained` VERIFIED@2.0.0, `constraint_selected=true` | ✓ |
| 4 | Missing versions (`g:a:1.0 ->` child-level) | UNRESOLVED (n)-class | `gd-conf→gd-lost` UNRESOLVED, `requested_version=1.0` | ✓ |
| 5 | Ambiguous relationships | Gradle's tier is resolved evidence — the unresolved analog IS the `(n)` class (documented; no AMBIGUOUS edges exist in this tier by design) | — | documented |
| 6 | Malformed input | disclosed `EXTRACTION_ERROR` (unit-tested; oracle scope = valid trees) | `test_malformed_output_is_disclosed_not_fatal` PASS | ✓ |
| 7 | Parent-child identity | (n)-parent edge UNRESOLVED with `parent_requested_version`; resolved edges carry parent+child purls | `gd-c∅→gd-d` UNRESOLVED; purls verified in contract tests | ✓ |
| 8 | Resolution-status disclosure | every (n)-class edge carries `GRADLE_VERSION_NOT_RESOLVED`; project-parent edges carry `PROJECT_PARENT_UNSUPPORTED` (counted separately) | confirmed on the comprehensive fixture | ✓ |

**Comprehensive fixture:** `r26_1/oracle_fixtures/comprehensive.txt`
(11 lines covering every scenario; edges JSON alongside).
**Extractor tallies:** verified 4 / unresolved 3 / direct_declarations 4 /
not_resolved_markers 2 — matching the oracle's independent expectations.

## 3. Results (correct / incorrect / missing / invented / mismatches)

**Post-fix comparison** (`r26_1/logs/phaseE_oracle_postfix.txt`, exit 0):

- Correct relationships: **7/7** (4 VERIFIED + 3 (n)-class UNRESOLVED)
- Incorrect relationships: **0** (WRONG VERIFIED 0; WRONG UNRESOLVED 0)
- Missing relationships: **0** (MISSING VERIFIED 0; MISSING UNRESOLVED 0)
- Invented relationships: **0**
- Confidence mismatches ((n) identity emitted VERIFIED): **0**
- Resolution-status mismatches: **0** (status placement verified by the
  identity-set comparison; both wrong/missing sets empty)

**Pre-fix sensitivity proof** (`r26_1/logs/phaseE_oracle_prefix_sensitivity.txt`,
exit 1 — the oracle MUST reject the old behavior): run against the
preserved pre-fix W1 payload, the oracle flags
`WRONG (VERIFIED): 1 — ('org.gradle.test:gd-c','3.0.0','org.gradle.test:gd-d','4.0.0')`
(the fabricated edge) and
`MISSING ((n) UNRESOLVED): 1 — ('org.gradle.test:gd-c','','org.gradle.test:gd-d','4.0.0')`
(the absent disclosure). A passing extractor-versus-oracle comparison is
therefore demonstrably NOT a shared-assumption artifact.

## 4. Real-evidence generation (Phase G — deferred)

| Check | Result |
|---|---|
| Gradle CLI | **absent** (`which gradle` — no result) |
| Gradle wrapper | **present**: `D:\data\Code test\prodtest\spring-petclinic\gradlew` (+ `gradle/wrapper/gradle-wrapper.properties`, distributionUrl `gradle-9.5.1`) |
| JDK | present (Microsoft OpenJDK 21.0.11) |
| Other candidates | wrongsecrets-master carries `gradlew` too; spring-petclinic is the controlled isolated target of choice |
| Constraint | running the wrapper downloads a Gradle distribution from services.gradle.org and resolves dependencies online = installing Gradle + network resolution → **requires explicit approval** per mandate §9. No install performed. |

**Exact command for future real-evidence generation (after approval):**

```
cd "D:\data\Code test\prodtest\spring-petclinic"
./gradlew dependencies --configuration runtimeClasspath > gradle-dependencies-runtime.txt
./gradlew dependencies --configuration compileClasspath > gradle-dependencies-compile.txt
python -I tools/oracle_gradle.py gradle-dependencies-runtime.txt <scan-or-edges.json>
```

(or the equivalent on any approved project; capture stdout to a file
registered as `gradle-dependencies.txt` for registry dispatch, record
SHA-256, scan through `python main.py`, and compare against the oracle).
Until then, Gradle validation remains explicitly **SYNTHETIC-fixture
labelled** and no real-world Gradle validation is claimed.
