# OVERNIGHT_EXECUTION_SUMMARY.md

**Window:** 2026-11-15, 20:15–22:00 IST (single session, sequential execution per cztask §B)
**Authorization:** cztask.md (OVERNIGHT EXECUTION — AUTHORIZATION ADDENDUM)
**Baseline at start:** `3d1ec9ce1e290f65fc40a0b9a94145d16dc33fd0` — verified, preserved.
**End state:** worktree on `evidence/real-gradle-validation` @ `3d1ec9c`; `fix/fr3-thread-cpu-budget` @ `3563a0e` (FF-able); feature branch untouched. **No merge, no push, no production movement, no R3.**

---

## 1. Completed tasks

| Task | Status | Branch | Commit | Key result |
|---|---|---|---|---|
| A1 — F-R3 implementation | **COMPLETE, review-ready** | `fix/fr3-thread-cpu-budget` | `3563a0eae4e50857e7e0cf547382bd4f97186d0f` (parent `3d1ec9c`; exactly 2 files, +420/−9) | `time.thread_time()` at all six measurement lines; 12-scenario red-first matrix; ALL gates green |
| A2 — real-Gradle evidence | **COMPLETE, evidence-ready** | `evidence/real-gradle-validation` @ `3d1ec9c` | none (evidence-only; zero repo modifications) | 2 real projects (Gradle 9.8.2/9.9.1) downloaded, reports generated, extractor+oracle validated; 4 findings registered |

## 2. Regression results (cztask §C)

- Full suite (single run, 24:06): **27 failed / 5,044 passed / 67 skipped** — reconciliation exact: 5,032 + 12 new = 5,044.
- Failure identities: **27/27 byte-identical**, sha256 head **`f62c7e25`** (`fr3/logs/fr3_failure_ids_norm.txt` vs `h1_ff/logs/ff_failure_ids_norm.txt`).
- npm byte-stability: **`67e638d8` byte-exact** (double-run identical; fingerprint-dedup 1928 = stored artifact 1:1; content identical modulo the disclosed `source`-path field; hash reproduced with stored order + stored path).
- W1: **43/43** (fresh synthetic-tree scan). Gradle suite: 35/35. Oracle two-direction: reject exit 1 / accept exit 0. No reruns were used to manufacture results; the one implementation-stage observation (S4 v1 boundary-flake) was fixed by test redesign and is disclosed.

## 3. Real Gradle evidence obtained

| | mockito-core (Gradle 9.8.2) | micrometer-core (Gradle 9.9.1) |
|---|---|---|
| Wrapper | sha256-pinned, validated at download | unpinned, downloaded |
| Report | 462 lines, exit 0 | 1710 lines, exit 0 |
| Extractor | **106 edges (101 VERIFIED / 5 UNRESOLVED)**, 5+ configurations merged, fingerprints on all VERIFIED | **0 edges — whole-file `EXTRACTION_ERROR`** |
| Oracle | 103 expected: **0 WRONG**, 2 MISSING, (c) 0 wrong/missing (**real (c) semantics PASS**) | **517 VERIFIED + 24 (c) expected** (blanked by F-RG-2) |
| CDX/SPDX/join | zero leak; established envelope; join npm-only (invariant) | trivially zero-leak |

**Findings (candidates — registered, NOT fixed):**
- **F-RG-1 (Medium):** `-> selected (*)` conflict+elision combo emitted UNRESOLVED with marker-contaminated version (2/106 mockito edges; safe direction).
- **F-RG-2 (High):** real `group:artifact -> selectedVersion` platform shape (no left version; 25 occurrences in micrometer) rejects the entire file.
- **O-RG-1 (Low):** oracle comparison tuples retain the elision marker in the same shape.
- **F-RG-3 (Low):** real Gradle 9 `(n)` = depth-1 markers of unresolvable configurations — consistent handling by both implementations; R2.6.1 fixture semantics should be reconciled when any `(n)` remediation happens.

## 4. Remaining limitations

1. F-R3: recorded cpu values are now per-thread (intended, disclosed); Windows `thread_time` ticks at 15.625 ms (sub-tick rows record 0.0 — irrelevant at 250/50 ms budgets); matrix bands calibrated on this machine (Python 3.14.3/win32) with ≥2× headroom.
2. A2: two-project JVM-only Gradle 9.x sample, one subproject each; no Gradle ≤ 8, no Android/AGP, no `gradle.lockfile` (absent in both repos → membership-only envelope not exercised on real data); network unrestricted environment only.
3. HikariCP/jacoco rejected (Maven); recorded for honesty.

## 5. Independent review readiness

**READY.** Two packages prepared:
- `audit_output/FR3_IMPLEMENTATION_REPORT.md` + `audit_output/fr3/REVIEW_PACKAGE.md` (manifest, per-artifact table, 6 reviewer reproduction steps).
- `audit_output/REAL_GRADLE_EVIDENCE_REPORT.md` + `audit_output/real_gradle/` (raw reports, wrapper configs, version logs, oracle logs, shape quantification, payload slices).
The persistent ledger `audit_output/OVERNIGHT_EXECUTION_STATE.md` carries the full phase log; permanent ledgers updated (D-025/D-026, V-017/V-018, handover section).

## 6. Approval gates still open (cztask §E — unchanged)

1. Independent review of F-R3 commit `3563a0e`.
2. FF integration of `fix/fr3-thread-cpu-budget` (only after review).
3. F-RG-1/F-RG-2 remediation proposal (R2.6.3-class, oracle correction paired) — separate authorization.
4. Evidence branch disposition; production integration; push.
5. R3 start.

**Stopped without merging, pushing, deploying, or starting R3, per cztask §F.**
