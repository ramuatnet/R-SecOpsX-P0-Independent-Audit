# REAL_GRADLE_EVIDENCE_REPORT.md

**Delivered:** 2026-11-15 (overnight execution, cztask §A2)
**Branch:** `evidence/real-gradle-validation` @ `3d1ec9ce1e290f65fc40a0b9a94145d16dc33fd0` (the authorized integrated baseline — no dependency on A1's F-R3 change; evidence-only work, **zero repository modifications**)
**Scope discipline:** no speculative constraint-to-dependency matching; no broad-coverage claims; extractor defects are **registered, not fixed** (cztask §E — changes outside the authorized F-R3 scope remain NOT AUTHORIZED).

---

## 1. Executive verdict

**A2 evidence DELIVERED for a two-project real-world sample (both modern Gradle 9.x, JVM-only).** The R-SecOpsX Gradle extractor parses real `gradle dependencies` output **partially**:

- **mockito-core (Gradle 9.8.2): parses** — 106 edges, **0 WRONG** vs the independent oracle; real `(c)` constraint semantics **PASS on real output**; one misclassification found (F-RG-1, false-UNRESOLVED direction).
- **micrometer-core (Gradle 9.9.1): does NOT parse** — one real-output shape (`group:artifact -> selectedVersion` with no requested version, F-RG-2) makes the whole file `EXTRACTION_ERROR` → 0 edges where the oracle reads 517 VERIFIED + 24 constraints.

Both failure directions are evidence-safe (no false VERIFIED is ever emitted; real defects undercount and disclose). **This report does NOT authorize any integration, remediation, or coverage claim.**

## 2. Environment, projects, commands (exact, preserved)

| Item | mockito | micrometer |
|---|---|---|
| Repo commit (shallow clone, depth 1) | `10b31ba2a8252cf340bc154c9e05224802a84691` | `9fb166aaf962d628865a4c349f6af0cb12717c08` |
| Wrapper distributionUrl | `gradle-9.8.2-bin.zip` | `gradle-9.9.1-bin.zip` |
| Wrapper checksum | **pinned** `distributionSha256Sum=21bd5da2de49b642904077f38c0efdc7778e92b3ed0889392dca61b97e389607` (validated by the wrapper at download) | not pinned |
| Download | 200 OK, services.gradle.org, verified by wrapper | 200 OK, services.gradle.org |
| JDK | Microsoft OpenJDK **21.0.11** (`C:\Program Files\Microsoft\jdk-21.0.11.10-hotspot\`), JAVA_HOME set | same |
| Command | `gradlew.bat --console=plain :mockito-core:dependencies` | `gradlew.bat --console=plain :micrometer-core:dependencies` |
| Exit code | **0** | **0** |
| Raw report | 39,267 chars / 462 lines | 90,208 chars / 1,710 lines |
| Preserved at | `audit_output/real_gradle/mockito/raw_dependencies.txt` (+ `gradle_version.txt`, `gradle-wrapper.properties`) | `audit_output/real_gradle/micrometer/…` (same set) |

Selection: representative JVM-only Gradle projects with committed wrappers (one Kotlin-DSL convention-plugin build, one platform-heavy build). Candidates HikariCP and jacoco were cloned and **rejected** — both migrated to Maven (`pom.xml`), recorded for honesty. `gradle.lockfile` absent in both projects → the membership-only lockfile envelope was **not exercisable on real data** (disclosed).

## 3. Extraction vs independent oracle (cztask steps 7–9)

Oracle: `tools/oracle_gradle.py` (independent depth-model parser, no shared code with the extractor).

| Metric | mockito-core | micrometer-core |
|---|---|---|
| Oracle expected VERIFIED | 103 (65 direct declarations) | **517** (295 direct declarations) |
| Oracle expected (n)-class UNRESOLVED | 0 | 0 |
| Oracle expected (c) constraints | 3 | 24 |
| Extractor VERIFIED | **101** | **0** |
| WRONG (VERIFIED) — false claims | **0** | 0 |
| MISSING (VERIFIED) | **2** | 517 (whole-file rejection) |
| (c) wrong/missing | **0 / 0 — real (c) semantics PASS** | blanked by F-RG-2 |
| Engine status | edges extracted (101 V / 5 U) | **`EXTRACTION_ERROR` → 0 edges** |

## 4. Findings (registered — remediation requires separate approval)

**F-RG-1 · Medium candidate · `-> selected (*)` combined shape misclassified.**
Real line (`mockito-core`): `|    \--- com.google.guava:guava:32.1.3-jre -> 33.4.0-jre (*)` — conflict resolution AND subtree elision on one node. The extractor emits the pair **UNRESOLVED with `child_version="33.4.0-jre (*)"`** (elision marker not stripped in the conflict path → unclean version → no fingerprint, 2/106 edges, 1.9%); the oracle expects the same pairs VERIFIED with selected version `33.4.0-jre`. **Direction-safe:** no false VERIFIED; a disclosure-only undercount. Sources: `real_gradle/mockito/gradle_edges.json` (the two edges), `logs/oracle_mockito.txt` (MISSING (VERIFIED) 2), `analysis/lock_graph/gradle.py` `_parse_node` conflict path. The R2.6.2 synthetic fixtures covered `(*)` and `->` separately, never combined — a real-output coverage gap.

**F-RG-2 · High candidate · no-left-version resolution shape rejects the whole file.**
Real lines (`micrometer-core`, 25 occurrences / ~6 unique identities, e.g. `+--- io.netty:netty-transport -> 4.2.20.Final`, `+--- org.jetbrains.kotlin:kotlin-bom -> 2.4.21`): platform/BOM-driven version selection prints **`group:artifact -> selectedVersion` with NO requested version**. `_parse_node` returns None → the extractor fails the **entire file** with `EXTRACTION_ERROR` (limitations: `unparseable gradle node: 'io.netty:netty-transport -> 4.2.20.Final'`) → 0 edges where the oracle reads 517 VERIFIED + 24 (c) constraints. Direction-safe (evidence blanked and disclosed, never fabricated), but a canonical real library (micrometer-core) is 100% unextractable today. Sources: `logs/oracle_micrometer.txt`, `logs/shape_analysis.txt`, `real_gradle/micrometer/scan/clean_report.json` (`graph_status=NO_VERIFIED_EDGES`, engine sources list the file).

**O-RG-1 · Low · oracle comparison-tuple artifact.** The oracle's MISSING tuples for F-RG-1 carry the elision marker inside the version string (`'33.4.0-jre (*)'`) — its elision handling does not cover the conflict+elision combination either. Counts unaffected (0 WRONG either way).

**F-RG-3 · Low · disclosure on real `(n)` semantics.** In both real reports every `(n)`-marked node sits at **depth 1 inside unresolvable configurations** (e.g. `api - API dependencies for 'main'. (n)`, `+--- net.bytebuddy:byte-buddy:1.17.7 (n)`) — real Gradle 9 prints `(n)` for unresolvable configurations, not for conflicted-away transitive deps. Depth-1 nodes are direct declarations in both implementations (no edges), so both report 0 `(n)`-class edges — **consistent, no defect**, but the R2.6.1 `(n)` fixture semantics ("conflicted-away transitive") never occurs in this real sample and should be reconciled with the unresolvable-configuration meaning when any future `(n)` remediation happens. `(n)`-marked `project …` references are handled by the existing project-reference disclosure path.

## 5. Format/validation behaviour on real evidence (cztask step 10)

| Surface | mockito-core | micrometer-core | Consistency |
|---|---|---|---|
| CycloneDX | **0** gradle-derived components | 0 | matches the established envelope: the R2.6.2 probe payload (accepted evidence) also has empty `sbom` and graph-only gradle edges — `gradle dependencies` text is a resolved-graph evidence tier, not an SBOM-manifest tier; **zero leak, zero overclaim** |
| SPDX | 0 gradle relationships | 0 | same |
| `verified_edge_join` | `edges_seen=101, matched=0, parented=0` | n/a (0 edges) | npm-only join by binding invariant #3 ("One join… npm-only today") — expected behaviour |
| Configurations | 5+ configurations merged into one deduped identity-stable edge set (`animalsniffer`, `checkstyle`, `jacocoAnt`, `testCompile/Classpath`, `testFixtures…`) | (would be) many incl. `kotlin*Classpath` | configuration-merge contract exercised on real data for mockito-core |
| `(c)` on real output | 3 constraint edges `('UNRESOLVED','GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY')`, no fingerprints — **oracle agreement 0 wrong/missing** | 24 expected (oracle), blanked by F-RG-2 | R2.6.2 semantics hold on real output |
| VERIFIED fingerprints | all 101 VERIFIED edges carry unique fingerprints | — | contract holds |

## 6. Limitations (explicit, per cztask "no broad coverage claims")

1. **Two projects, one subproject each** (mockito-core, micrometer-core), JVM-only, modern Gradle 9.x only. No Android/AGP, no Kotlin-multiplatform trees, no Gradle ≤ 8, no `gradle.lockfile` (absent in both repos), no multi-project root aggregation report.
2. Dependency resolution ran against Maven Central/Google with full network access; offline/environments with mirrors were not exercised.
3. F-RG-1/F-RG-2 are **candidates**: severity and fix design belong to a future remediation proposal with its own approval (extractor changes are outside A2's authorization).
4. The oracle itself has the O-RG-1 tuple artifact; a future F-RG-1 remediation should pair with the oracle correction to keep the two-direction proof meaningful.
5. Raw evidence preserved verbatim; the driver (`gradle_evidence_driver.py`) exited 1 **because of the two oracle FAILs** — by design (gates must not pass silently). Driver console transcript: `logs/driver_stdout.txt`; shape quantification: `logs/shape_analysis.txt`; per-project payloads: `real_gradle/<project>/scan/`, edge slices: `real_gradle/<project>/gradle_edges.json`.

## 7. Readiness statement

**EVIDENCE READY FOR INDEPENDENT REVIEW.** No integration, no push, no extractor changes, no production movement. Approval gates still open: F-RG-1/F-RG-2 remediation proposal (separate authorization), review of this evidence, and the standing A1/E gates (review → integration → production → push → R3).
