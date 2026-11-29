# OVERNIGHT_EXECUTION_STATE.md

**Authorization:** cztask.md (2026-11-15) — overnight execution addendum.
**Starting integrated baseline:** `3d1ec9ce1e290f65fc40a0b9a94145d16dc33fd0`
(`feature/r2-multiecosystem-graph`, verified at session start).
**Worktree:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` (pre-existing dirty state preserved:
`M data/.vuln_cache.json`; untracked `audit_output/`, `data/.intel_feed_cache.json`,
`data/.maven_pom_cache.json`, `data/outputs/`, juice-shop zip, `p0_acceptance_out/`).
**Python:** 3.14.3, win32. **Ledger rule:** updated after every completed phase; the next
session resumes from this file.

## Task ledger

| Field | A1 — F-R3 implementation | A2 — Real Gradle evidence |
|---|---|---|
| Task ID | A1 (cztask §A1) | A2 (cztask §A2) |
| Status | **COMPLETE (B.1–B.6)** — review-ready, NOT integrated | **COMPLETE (B.7–B.10)** — evidence-ready, NOT integrated |
| Branch | `fix/fr3-thread-cpu-budget` @ **`3563a0e`** (parent `3d1ec9c`; FF-able) | `evidence/real-gradle-validation` @ `3d1ec9c` (no commits — evidence-only, zero repo changes) |
| Commit | `3563a0eae4e50857e7e0cf547382bd4f97186d0f` (exactly 2 files, +420/−9) | none |
| Last completed phase | B.6 implementation report + review package delivered | B.10 REAL_GRADLE_EVIDENCE_REPORT.md delivered |
| Validation result | ALL GATES GREEN: red-first 4/8 as calibrated; redos 25/25; gradle 35/35; oracle 2-direction (exit 1/0); W1 43/43; npm byte-stability `67e638d8` byte-exact; leak zero; regression 27/**5,044**/67 (5,032+12 exact); identities **27/27 byte-identical f62c7e25** | mockito-core: 106 edges, 0 WRONG vs oracle, real (c) PASS; micrometer-core: whole-file EXTRACTION_ERROR (F-RG-2). Findings F-RG-1 (Medium cand.), F-RG-2 (High cand.), O-RG-1, F-RG-3 — registered, NOT fixed |
| Evidence directory | `audit_output/fr3/` (+ `FR3_IMPLEMENTATION_REPORT.md`, `fr3/REVIEW_PACKAGE.md`) | `audit_output/real_gradle/` (+ `REAL_GRADLE_EVIDENCE_REPORT.md`) |
| Blocker | none | none |
| Next action | INDEPENDENT REVIEW of `3563a0e` (cztask §E: review must precede integration; FF needs separate approval) | INDEPENDENT REVIEW of evidence; F-RG-1/F-RG-2 remediation proposal needs separate authorization |

## Phase log

- **B.1 (done):** baseline `3d1ec9c` verified on `feature/r2-multiecosystem-graph`;
  dirty/untracked state preserved; Python 3.14.3 confirmed; branch
  `fix/fr3-thread-cpu-budget` created; six `process_time` measurement lines confirmed at
  `core/regex_budget.py:838/842/861/1060/1072/1125` exactly per the approved proposal.
- **B.2 (done):** design-time calibration probes (evidence
  `audit_output/fr3/logs/phase1_calibration.py/.txt`, `phase1b_calibration.py/.txt`):
  single-rule windows do NOT contaminate reliably pre-fix (spinner starvation), multi-rule
  acceptance-shape windows DO (5 MB 8-spinners: worst row 1343.8 ms, 8 rows over budget;
  1-spinner total 1.87x; 1 MB per-row 7 band violations). Windows thread clocks tick at
  15.625 ms (GetThreadTimes, 64 Hz) — bands carry absolute floor cushions. 12-scenario
  matrix appended additively to `tests/test_redos_budget.py` (+405 lines; 2 import lines).
- **B.2 red run (done):** `red_run_matrix.txt` — 4 failed / 8 passed, EXACTLY per the
  proposal's red-expectations: S2 (band 1187.5 > 1040.6), S3 (9 rows over 250 ms budget,
  worst 1343.75), S5 (NODE_REDOS_REGEX 359.4 under load), S7 (structural pin) red;
  S1/S4/S6/S8-S12 green pre-fix.
- **B.3 (done):** `time.process_time()` → `time.thread_time()` at all six measurement
  lines (single replace_all, exactly 6 sites); docstring disclosure (timed_finditer,
  rule_finditer, collector comment). S4 v1 (wall-threshold rule pick) proved
  boundary-flaky — rewritten (v2) to a deterministic non-suspect match-dense probe with
  budget_ms=1; disclosed in test docstring. Green runs: redos module **25/25** (13
  existing + 12 new, `green_run_redos_module2.txt`), gradle **35/35**
  (`green_run_gradle.txt`).
- **B.3 targeted gates (done):** `fr3_targeted_gates.py` → `fr3_targeted_gates.txt`,
  ALL GREEN: oracle reject exit 1 (stored pre-fix payload) / accept exit 0 (fresh
  extraction); W1 43/43 fresh synthetic-tree scan; npm byte-stability — double-run
  identical (3856 raw = 2x lockfile dual representation), fingerprint-dedup 1928 ==
  stored artifact 1:1, content byte-identical modulo source path, canonical hash ==
  `67e638d8` byte-exact (stored order + stored path substitution); W1 payload 0 CDX
  gradle entries + 0 SPDX gradle rels; probe constraint edge
  (UNRESOLVED, GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY) unchanged. NOTE: gradle edges
  carry ecosystem 'maven' (maven-style coordinates) + resolution_status (not
  relationship) — gate filters corrected accordingly.
- **B.4 (in flight):** full regression launched in background
  (`fr3_full_regression.log`); expected 27 / 5,044 (5,032 + 12 new) / 67; identity diff
  vs `f62c7e25` after completion. NO concurrent CPU-heavy work (wall-sensitive tests).
- **B.7 recon (done, read-only):** JDK 21.0.11 (JAVA_HOME set) compatible with Gradle
  9.x. Scanner discovery = exact filename `gradle-dependencies.txt` (registry.py:47).
  HikariCP + jacoco cloned then REJECTED (both are Maven projects now — pom.xml).
  Selected: **mockito** @ `10b31ba2a8252cf340bc154c9e05224802a84691` (wrapper Gradle
  **9.8.2**, pinned distributionSha256Sum `21bd5da2de49b642904077f38c0efdc7778e92b3ed0
  889392dca61b97e389607`) and **micrometer** @ `9fb166aaf962d628865a4c349f6af0cb12717c0
  8` (wrapper Gradle **9.9.1**, no pinned checksum). Target subprojects: mockito-core,
  micrometer-core. Network verified via Python urllib (Git-Bash curl is broken on this
  box: getaddrinfo thread failure — use python/git for network ops). Gradle JVM work
  HELD until the regression finishes (no CPU contention).
- **B.8 (done):** evidence branch created from `3d1ec9c` (F-R3 has no bearing on Gradle
  extraction); wrapper distributions downloaded and validated (mockito's pinned sha256
  verified by the wrapper); real dependency reports generated (`gradlew.bat
  --console=plain :mockito-core:dependencies` / `:micrometer-core:dependencies`, both
  exit 0; 462 / 1710 lines); raw reports + wrapper properties + version logs preserved.
- **B.9 (done):** scans + oracle + payload semantics: mockito-core 106 edges (101
  VERIFIED / 5 UNRESOLVED = 3 real (c) constraints + 2 marker-carrying), 0 WRONG vs
  oracle, 2 MISSING (F-RG-1: `-> selected (*)` conflict+elision combo emitted
  UNRESOLVED with marker-contaminated version — safe direction); real (c) semantics
  PASS (0 wrong/missing); (n) depth-1-in-unresolvable-configurations consistency
  confirmed (both implementations, 0 (n)-class edges). micrometer-core: **whole-file
  EXTRACTION_ERROR** on the real no-left-version platform shape `g:a -> v`
  (F-RG-2; 25 occurrences; oracle reads 517 VERIFIED + 24 (c)) — one unparseable line
  blanks the entire evidence source. CDX/SPDX/join: zero-leak, established-envelope
  consistent (R2.6.2 probe shape), join npm-only by invariant. Quantification:
  `real_gradle/logs/shape_analysis.txt`; oracle logs
  `real_gradle/logs/oracle_{mockito,micrometer}.txt`.
- **B.10 (done):** REAL_GRADLE_EVIDENCE_REPORT.md delivered — findings F-RG-1 (Medium
  candidate), F-RG-2 (High candidate), O-RG-1 (oracle tuple artifact), F-RG-3 (real
  (n)-semantics disclosure) — all REGISTERED, NOT fixed (cztask §E; extractor changes
  out of A2 authorization). Zero repository modifications on the evidence branch.

## Regression requirements (cztask §C, reference values)

- Full suite: 5,032 passed / 27 failed / 67 skipped.
- Failure identities: `f62c7e25` (27/27 byte-identical required).
- npm byte stability: `67e638d8`. W1: 43/43. Gradle suite: 35/35.

## Phase log

- **B.1 (done):** baseline `3d1ec9c` verified on `feature/r2-multiecosystem-graph`;
  dirty/untracked state preserved; Python 3.14.3 confirmed; branch
  `fix/fr3-thread-cpu-budget` created; six `process_time` measurement lines confirmed at
  `core/regex_budget.py:838/842/861/1060/1072/1125` exactly per the approved proposal.

## Independent review outcomes (2026-11-15, follow-up review task) — most recent state

1. **A1 F-R3 independent review DELIVERED (`FR3_INDEPENDENT_REVIEW.md`): verdict
   ACCEPTED_WITH_DISCLOSED_LIMITATIONS.** All seven verification points PASS (six
   sites exact; zero enforcement changes; matrix red-first reproducible from the
   committed state via temp worktree at 3d1ec9c — 4 red/8 green; Windows tick
   accommodation verified; independent full regression 27/5,044/67 identities 27/27
   byte-identical f62c7e25; commit exactly 2 files). **NEW FINDING R-FR3-1 (Medium,
   test-only): S2's 1.4x+100 band is mis-calibrated — 3/5 margin-probe passes FAIL
   post-fix (ratios 0.97-1.91x; the calling thread's own GIL-switch overhead is real
   CPU and reaches ~2.3x; the report's "≤~1.2x post-fix" claim is corrected on the
   record).** R-FR3-2 Low (S3/S5 contended budget headroom ~1.15x). Recommended:
   test-only band correction as a hygiene-class authorization; integration remains
   approval-gated.
   Evidence: `audit_output/fr3_review/logs/` (review_red_run, review_redos_module_
   postfix, s2_margin_probe, review_gradle_postfix, review_targeted_gates_stdout,
   fr3_review_full_regression.log, review_failure_ids_norm).
2. **A2 real-Gradle evidence independent review DELIVERED
   (`REAL_GRADLE_INDEPENDENT_REVIEW.md`): verdict ACCEPTED_WITH_DISCLOSED_LIMITATIONS.**
   F-RG-1 CONFIRMED (minimal-fixture reproduction: extractor emits
   `child_version='33.4.0-jre (*)'` UNRESOLVED/no-fingerprint vs oracle VERIFIED);
   F-RG-2 CONFIRMED (EXTRACTION_ERROR reproduced; precision correction: the oracle
   SILENTLY SKIPS the 25 no-left-version lines — parsed=0 — and 54 subtree nodes are
   skip-orphaned/miscounted as direct by the oracle; the shape is unhandled by BOTH);
   O-RG-1 CONFIRMED (code+empirical; no count effect); real-(n) CONFIRMED and
   strengthened (0 (n) nodes at edge positions in both samples; 0 VERIFIED edges
   touch a depth>=2 (n) identity — no promotion); CDX/SPDX/join CONFIRMED
   established-consistent (npm-only join, zero leak).
   Evidence: `audit_output/fr3_review/logs/` (review_oracle_mockito/micrometer,
   rg_repro, rg_verify2, n_depth_check) + `fr3_review/scratch/frg1_fixture/`.
3. **Remediation proposals DELIVERED (NOT implemented):**
   `F_RG_2_REMEDIATION_PROPOSAL.md` (PRIORITY 1 — semantics: `g:a -> v` = resolved at
   selected version, VERIFIED + `version_selected_by_platform` qualifier; paired
   oracle fix + skip-orphan correction; bounded node-level hardening option;
   red-first 8-scenario matrix from real fixtures) and `F_RG_1_REMEDIATION_PROPOSAL.md`
   (PRIORITY 2 — selected-side marker strip in extractor AND oracle; 7-scenario
   matrix; sequencing F-RG-2 → F-RG-1). Both require separate implementation
   authorization.
4. State: worktree restored to `evidence/real-gradle-validation` @ `3d1ec9c`;
   `fix/fr3-thread-cpu-budget` @ `3563a0e` unchanged; zero source/test modifications,
   zero commits by the review. NO push/merge/production/R3.
5. Exact next action: awaiting explicit approval — (a) R-FR3-1 test-band correction
   (hygiene-class, test file only), (b) FF integration of fix/fr3-thread-cpu-budget
   (accept on review evidence; disclose R-FR3-1 until corrected), (c) F-RG-2 then
   F-RG-1 remediation authorizations, (d) production/push, (e) R3.

## R-FR3-1 S2 calibration delivered (cgptask2.md, 2026-11-16) — most recent state

1. Task R-FR3-1 (stabilize S2) EXECUTED per cgptask2.md on SEPARATE branch
   `fix/fr3-s2-test-calibration` @ **`972fbe3`** (single commit from `3563a0e`;
   diff = exactly tests/test_redos_budget.py +101/−21; `3563a0e` unchanged;
   pre-existing dirty state preserved). Deliverable: FR3_S2_CALIBRATION_REPORT.md.
2. Calibration study (12+12 alternating passes,
   `fr3_s2/logs/s2_distribution_study.py/.txt`): the proposed `2.5xquiet+150`
   threshold REJECTED — passes 6/12 pre-fix runs (pre-fix contamination ratio
   1.96-3.53x OVERLAPS the post-fix GIL-overhead ratio 0.90-1.73x, so no
   quiet-relative threshold can separate at 1 spinner). S2 redesigned (v3,
   disclosed rename `..._band` → `..._envelope`): load-adaptive invariant
   `recorded_total <= calling-thread time.thread_time delta + 300 ms`, with
   spinner-activity floor (250 ms; min observed 687.5) + budget preservation
   retained. Post-fix excess observed [-31.2, +0.0] ms; pre-fix excess
   [+671.9, +1390.6] ms — clean >=2.2x separation both directions.
3. ALL acceptance gates green: S2 10/10 PASS vs `3563a0e`
   (`fr3_s2/logs/postfix_s2_run_1..10.txt`); S2 10/10 FAIL vs `3d1ec9c`
   (`prefix_s2_run_1..10.txt` — detection via the preservation line, worst
   pre-fix row 375-437 ms; the envelope line independently validated 12/12 by
   the study instrument); ReDoS module 25/25; gradle 35/35; oracle two-direction
   unchanged; W1 43/43; npm byte-stability `67e638d8`; full regression
   27/5,044/67 (23:01) identities 27/27 byte-identical (`f62c7e25`).
4. State: worktree on `fix/fr3-s2-test-calibration` @ `972fbe3`; NO merge, NO
   push. The F-R3 line is now `3563a0e` + `972fbe3` (FF-able onto
   `feature/r2-multiecosystem-graph` @ `3d1ec9c` as a 2-commit series).
5. Exact next action: awaiting explicit approval — (a) independent review of
   `972fbe3` (and/or acceptance on this evidence), (b) FF integration of the
   F-R3 line into the feature branch, (c) F-RG-2 → F-RG-1 remediation
   authorizations, (d) production/push, (e) R3.

## R-FR3-1 S2 correction independent review (2026-11-16) — most recent state

1. Independent review of `972fbe3` DELIVERED (`FR3_S2_INDEPENDENT_REVIEW.md`):
   **verdict REJECTED.** §4 static verification clean (test-file-only diff
   +101/−21, parent `3563a0e` intact, dirty state preserved). §3 reproduction:
   S2 10/10 post-fix PASS ✓; S2 **1/10 pre-fix FAIL — MANDATORY GATE NOT MET**
   (expect 10/10); module 25/25 ✓; gradle 35/35 ✓; full regression
   27/5,044/67 (19:16) identities 27/27 `f62c7e25` ✓.
2. ROOT CAUSE (quantified, evidence `audit_output/fr3_s2_review/logs/`):
   S2's measurement windows are NOT equivalent — `_run_js_rules` performs the
   cold `from scanner import sast` inside the spinner/envelope window but
   outside every rule's row window. When the GIL split favors the spinner
   during that import (observed: spinner 7687 ms CPU of which ~7100 ms in the
   import phase; run_wall 9231 ms), the pre-fix contamination hides in the
   unmeasured phase and the external envelope's import-caller CPU (~600 ms)
   cancels the rules-phase contamination (~578 ms) → excess ≈ −31…+15.6 ms →
   false PASS with process_time bytecode-verified at test time (plugin probes
   s2_probe_plugin/2/3, s2_anomaly_probe). The implementation's 10/10 pre-fix
   FAIL was a favorable-luck sample (contamination landed in the rows; budget
   line fired at 375–437 ms). With the import outside the window the same
   pre-fix code fails 10/10 (excess = +578…+906 = spinner-in-rules).
3. Required correction before acceptance (bounded, test-file only):
   (a) hoist `from scanner import sast` to module import time; (b) raise the
   spinner floor ABOVE the envelope allowance (e.g., floor 500 > allowance
   300) so guaranteed contamination provably exceeds the allowance;
   (c) re-validate 10/10 pre-fix FAIL standalone AND in-module. Shared latent
   risk noted for S3/S5/S10/S11 (same window structure; lower severity).
4. State: worktree unchanged on `fix/fr3-s2-test-calibration` @ `972fbe3`;
   zero source/test modifications, zero commits by the review. NO merge/push.
5. Exact next action: awaiting explicit approval — (a) implement the S2 window
   + floor correction (follow-up commit on the same branch or a new bounded
   branch), (b) re-review, (c) then FF integration of the F-R3 line
   (`3563a0e` + corrected S2), (d) F-RG-2 → F-RG-1 remediation
   authorizations, (e) production/push, (f) R3.

## S2 v4 window-equivalence correction delivered (2026-11-16) — most recent state

1. S2 v4 correction DELIVERED on SEPARATE branch `fix/fr3-s2-window-equivalence`
   @ **`5f32431`** (single commit from `972fbe3`; diff = exactly
   tests/test_redos_budget.py, +110/−59). Deliverable:
   FR3_S2_V4_CORRECTION_REPORT.md; evidence under audit_output/fr3_s2_v4/.
2. Defect remediated (per FR3_S2_INDEPENDENT_REVIEW.md REJECTED verdict):
   (a) `from scanner import sast` hoisted to module scope -- no cold import
   can fall inside any measurement window (gap tt0->first row = 0.00 ms in
   24/24 calibration passes); (b) spinner CPU checkpointed IN-WINDOW
   (spinner_in_window); floor raised to **450 ms > 300 ms allowance**
   (500 ms evaluated and REJECTED as flake-thin vs the observed 500.0 ms
   battery minimum); (c) envelope/contamination assertion ordered BEFORE
   the budget line so pre-fix failures demonstrate the intended
   contamination assertion; (d) vacuous-pass guard (rows non-empty).
3. Calibration (12+12, v4 boundaries): pre-fix excess [+515.6, +1234.4] ms
   (0/12 pass) vs post-fix [−15.6, +0.0] ms (12/12 pass) — deterministic
   separation, GIL-lottery dependence eliminated.
4. Red-first validation **40/40 runs**: standalone 10/10 pre-fix FAIL via
   "process-wide contamination" (clock=process_time recorded every run) +
   10/10 post-fix PASS (clock=thread_time); full-module 10/10 pre-fix with
   S2 red via contamination (4 failed/21 passed, red set S2/S3/S5/S7) +
   10/10 post-fix 25 passed. Temp worktrees at `3d1ec9c`/`3563a0e`
   (historical commits untouched; bindings recorded per run).
5. ALL §5 gates green: module 25/25; gradle 35/35; oracle two-direction;
   W1 43/43; npm `67e638d8`; full regression 27/5,044/67 (17:39); identities
   27/27 byte-identical `f62c7e25`. §3 inspection: S3/S5/S10/S11 NO CHANGE
   required (only shared effect = the import hoist, mandated by §2A).
6. State: worktree on `fix/fr3-s2-window-equivalence` @ `5f32431`; NO
   merge, NO push. F-R3 line is now THREE commits: `3563a0e` (thread_time)
   + `972fbe3` (S2 v3) + `5f32431` (S2 v4). The v3 commit is superseded by
   v4 on the same test scenario (history preserved; both on this branch).
7. Exact next action: awaiting explicit approval — (a) independent review
   of `5f32431`, (b) FF integration of the F-R3 line into
   `feature/r2-multiecosystem-graph`, (c) F-RG-2 -> F-RG-1 remediation
   authorizations, (d) production/push, (e) R3.

## S2 v4 independent review (2026-11-16) — most recent state

1. Independent review of `5f32431` DELIVERED
   (`FR3_S2_V4_INDEPENDENT_REVIEW.md`): **verdict ACCEPTED.** All §2 window
   points verified from committed code + runtime (gap tt0->first row
   <= 0.098 ms over 50 instrumented runs; post-fix excess [−31.2, +0.0] ms
   telescoping bound). §4 red-first reproduction 40/40 exact: pre-fix
   20/20 FAIL via the "process-wide contamination" assertion
   (clock=process_time recorded every run; excess == sp_in_win), post-fix
   20/20 PASS (clock=thread_time) — standalone + full-module contexts.
   §3 floor assessment (n=50 incl. 10 runs under 4 competing CPU burners):
   global sp_in_win min 484.4 ms -> margin 34.4 ms (~2.2 ticks, slightly
   below the correction report's >=3-tick claim — non-blocking, fail-safe
   direction, margin WIDENS under load to 687.5-921.9); sabotaged-spinner
   negative control 3/3 FAIL on the floor assertion (vacuous pass
   impossible). §5: hoist side-effects none (shared _Spinner/_spinners
   byte-identical; same module objects; rows never included import CPU).
   §6 gates reproduced: module 25/25; gradle 35/35; oracle 2-direction;
   W1 43/43; `67e638d8`; full regression 27/5,044/67 (19:24); identities
   27/27 `f62c7e25`. §7 static clean (test-file-only, parent 972fbe3,
   3563a0e core untouched across the series).
2. Evidence: audit_output/fr3_s2_v4_review/logs/ (40 battery logs with
   bindings + values, load battery, weak-spinner control,
   review_value_distributions.txt, regression + identity + gates).
3. State: worktree unchanged on `fix/fr3-s2-window-equivalence` @ `5f32431`;
   review temp worktrees removed; zero source/test changes, zero commits.
   NO merge/push.
4. Exact next action: awaiting explicit approval — (a) FF integration of
   the F-R3 line (`3563a0e` + `972fbe3` + `5f32431`) into
   `feature/r2-multiecosystem-graph`, (b) F-RG-2 -> F-RG-1 remediation
   authorizations, (c) production/push, (d) R3.

## F-R3 series FF integration delivered (2026-11-16) — most recent state

1. Fast-forward integration EXECUTED AND VERIFIED (explicitly authorized):
   feature/r2-multiecosystem-graph is now at **`5f3243104aff76c4688b98db61
   82642dfb12f5ee`** (ff from `3d1ec9c` via `git merge --ff-only`, NO merge
   commit, trees identical to the validated source HEAD). The R2 feature
   line now carries the F-R3 series: `3563a0e` (thread_time fix + matrix) +
   `972fbe3` (S2 v3) + `5f32431` (S2 v4).
2. Preflight 9/9 PASS (refs, ancestry = exactly 3 commits, review verdict
   ACCEPTED, diffs scoped 2-file/1-file/1-file, dirty state recorded);
   post-verification 10/10 PASS (linear history, 6x thread_time / 0x
   process_time, hoist + boundaries intact, dirty state byte-identical).
3. Post-integration gates all green with NO deviations: ReDoS module 25/25;
   gradle 35/35; oracle two-direction (reject exit 1 / accept exit 0);
   W1 43/43; npm byte-stability `67e638d8`; full regression
   27/5,044/67 (23:48) identities 27/27 byte-identical (`f62c7e25`);
   S2 v4 practical check (3/3 post PASS on integrated HEAD + 1 pre-fix red
   via the contamination assertion in a temp worktree).
4. Deliverable: FR3_FAST_FORWARD_INTEGRATION_REPORT.md; evidence under
   audit_output/fr3_ff/. NO push performed.
5. State: worktree on feature/r2-multiecosystem-graph @ 5f32431.
   Residual pointers (dispositions = separate approval):
   fix/fr3-s2-window-equivalence @ 5f32431, fix/fr3-s2-test-calibration @
   972fbe3, fix/fr3-thread-cpu-budget @ 3563a0e, plus the standing older
   pointers (fix/h1-fr2-docstring @ 3d1ec9c, fix/r262 @ 04e4bde,
   fix/r261 @ 6dc5566, fix/r251 @ cc28ddb, evidence/real-gradle-validation
   @ 3d1ec9c).
6. Open follow-ups (all separate approvals): F-RG-2 -> F-RG-1 remediation
   authorizations (proposals delivered), evidence-establishment items,
   remaining hygiene batch, production/push decision, R3 start.
7. Exact next action: await explicit approval. No work may start without
   separate approval.

## F-RG-2 implementation delivered (2026-11-16) — most recent state

1. F-RG-2 (Gradle platform/BOM-selected version shape) DELIVERED per the
   approved proposal F_RG_2_REMEDIATION_PROPOSAL.md on SEPARATE branch
   `fix/rg2-platform-selected-version` @ **`3fbc317`** (single commit from
   the integrated baseline 5f32431; exactly the 3 proposal-authorized
   files: analysis/lock_graph/gradle.py +86/−15, tools/oracle_gradle.py
   +39/−15, tests/test_lock_graph_gradle.py +341/−15). F-RG-1 untouched
   (pinned by test_frg2_s8). Deliverable: F_RG_2_IMPLEMENTATION_REPORT.md;
   evidence under audit_output/frg2/.
2. Scope: extractor platform branch (g:a -> selected = resolved at
   selected version, VERIFIED + fingerprint + version_selected_by_platform
   qualifier, no invented requested_version; `(*)` stripped on the
   platform path ONLY); paired oracle parsing (§3.1) + skip-orphan
   sentinel fix (§3.2) + two-direction proof (§3.3); §5 hardening
   (unparseable leaf -> invalid_nodes tally + limitation; with-subtree ->
   EXTRACTION_ERROR retained).
3. Red-first: 11 red / 3 green preservation (S1-S6, S9-S13 red; S7/S8/S14
   green). Test accounting: 35 existing (2 updated per §5 sanction:
   test_malformed_output_is_disclosed_not_fatal +
   test_malformed_constraint_output_is_disclosed) + 14 new = 49/49.
4. Gates ALL green: suite 49/49; oracle 2-direction (reject 1/accept 0);
   mockito identity-IDENTICAL 106/106 + oracle side unchanged (0 WRONG /
   2 MISSING F-RG-1); micrometer FIRST-EVER extraction 547 edges (493
   VERIFIED, 24 unique (c)) with oracle 0 WRONG + 23/23 MISSING
   F-RG-1-attributable (48 combo lines -> 23 unique after dedup; exact
   exit-0 agreement unreachable without F-RG-1 — prohibited scope,
   disclosed); CDX/SPDX zero-leak both projects; W1 43/43; npm
   `67e638d8`; full regression 27/5,058/67 (21:09) identities 27/27
   `f62c7e25` (5,044+14 exact). Disclosures: 9 `g:a (n)`-without-arrow
   leaves dropped+named (invalid_nodes: 9); S11 fixture corrected during
   red phase (documented).
5. State: worktree on fix/rg2-platform-selected-version @ 3fbc317. NO
   merge, NO push. F-RG-1 remains the next remediation (priority 2).
6. Exact next action: awaiting independent review of `3fbc317`, then
   separate integration approval. No work may start without approval.

## F-RG-2 independent review (2026-11-16) — most recent state

1. Independent review of `3fbc317` DELIVERED (FRG_2_INDEPENDENT_REVIEW.md):
   **verdict ACCEPTED.** All 12 requirements + special scrutiny verified:
   scope/parent clean (3 files, parent 5f32431); platform branch purely
   additive (3-part conflict path zero diff; mockito FULL payload
   byte-identical pre/post); zero fabricated requested_versions; full line
   accounting 1710/1710; 25/25 previously-skipped lines individually
   accounted; the 54-orphan model reproduced exactly and resolved (0
   orphan promoted: direct 305 == depth-1 count, 0 sentinel leakage);
   48 combo lines -> 23 MISSING identities 23/23 F-RG-1-attributable
   (0 WRONG, 0 unexplained); 9 (n)-leaves tallied+named with
   leaf-removal invariance; (c)/(n) exact both reports (24=24, 3=3, 0=0);
   two malformed-test updates §5-faithful (no weakening); genuine
   two-direction (pre-fix REAL output rejected naming the platform
   identity; partial payload rejected; post-fix accepted); 49/49, W1
   43/43, `67e638d8`, regression 27/5,058/67 (22:07) identities 27/27
   `f62c7e25`; CDX/SPDX leak 0 both real projects.
2. Findings: F-RG2-R1 Low (PRE-EXISTING oracle diagnostic [:5] truncation
   — counts/sets complete, display truncated); F-RG2-R2 Low latent
   (empty-string parent_requested_version for platform+not_resolved
   parents; 0 on real corpora); F-RG2-R3 Info (commit-subject "§5"
   mangling). None blocking.
3. Evidence: audit_output/frg2_review/ (logs/reconciliation*.txt,
   genuine_two_direction.txt, review_targeted_gates*, regression + ids).
   Read-only: zero source/test/commit changes by the review.
4. Exact next action: awaiting explicit approval — (a) integration of
   `3fbc317` (review ACCEPTED), (b) F-RG-1 remediation authorization
   (priority 2; proposal F_RG_1_REMEDIATION_PROPOSAL.md), (c)
   production/push, (d) R3.

## F-RG-2 FF integration + ledger synchronization delivered (2026-11-16) — most recent state

1. Explicitly authorized F-RG-2 local FF integration EXECUTED AND
   VERIFIED: feature/r2-multiecosystem-graph @
   **`3fbc317dfbef917ca7205059f81bbbe33936a744`** (ff from `5f32431`; NO
   merge commit; trees identical; exactly 3 files +451/−15; linear,
   rev-list 5f32431..HEAD = 1). Deliverable:
   F_RG_2_FAST_FORWARD_INTEGRATION_REPORT.md; evidence
   audit_output/frg2_ff/.
2. Gates ALL GREEN: gradle 49/49; ReDoS 25/25; targeted gates 13/13
   (oracle two-direction exit 1/0; W1 43/43 0-wrong; npm byte-stability
   `67e638d8` byte-exact; zero leak both payloads; probe constraint edge
   unchanged); real-report oracle re-run at the integrated HEAD
   (mockito identity-IDENTICAL 106/106, 0 WRONG / 2 MISSING = F-RG-1
   unchanged; micrometer 547 edges 493 VERIFIED, 0 WRONG, MISSING
   F-RG-1-attributable, 0 constraint-confidence mismatches, exit 0);
   full regression 27/5,058/67 (24:45) identities 27/27 byte-identical
   (`f62c7e25`); F-R3 series intact (6× thread_time / 0× process_time);
   worktree preserved byte-identical through checkout and all runs.
3. Ledger synchronization delivered (same authorization):
   PROJECT_DECISION_LOG.md D-029..D-034 + PROJECT_VALIDATION_LEDGER.md
   V-021..V-026 — backfilled strictly from verified session evidence
   (the sections above + delivery/review reports); no invented entries.
4. State: worktree on feature/r2-multiecosystem-graph @ `3fbc317`;
   fix/rg2-platform-selected-version residual pointer at `3fbc317`
   (disposition = separate approval). NO push, NO production movement,
   NO R3.
5. Exact next action: awaiting explicit approval — (a) F-RG-1 remediation
   authorization (priority 2; proposal F_RG_1_REMEDIATION_PROPOSAL.md
   ready), (b) hygiene/evidence-establishment batch, (c) production/push
   decision, (d) R3. No work may start without separate approval.

## Overnight plan executed (nov16task.md, 2026-11-16) — most recent state

1. nov16task.md executed: §1 preflight COMPLETE (OVERNIGHT_PREFLIGHT_
   REPORT.md + logs audit_output/overnight/preflight/ — baseline fully
   reproduced: gradle 49/49, ReDoS 25/25, targeted driver 13/13, W1
   43/43, npm `67e638d8`, oracle two-direction, real-report oracle
   mockito-identity-IDENTICAL/micrometer-clean, full regression 27/5,058/
   67 (20:14) identities 27/27 `f62c7e25` byte-identical); §2 F-RG-1
   preparation COMPLETE with the authorization gate HELD — **implementation
   NOT authorized** (absent from task instructions and decision ledger) →
   F_RG_1_OVERNIGHT_READINESS_REPORT.md status READY_FOR_AUTHORIZATION
   (proposal verified current; verbatim fixtures preserved; 8-scenario
   red-first matrix designed incl. F-RG-2 compatibility pin; branch-name
   discrepancy disclosed); §3 hygiene triage COMPLETE
   (OVERNIGHT_HYGIENE_EVIDENCE_TRIAGE.md + OVERNIGHT_REMEDIATION_BACKLOG.md
   B-1..B-8 — all items evidence-located, classified, nothing implemented,
   zero documentation-only corrections qualified: GAP-13 blocked on the
   protected repo, F-R5-1R closed by record convention); §4 evidence
   establishment COMPLETE (OVERNIGHT_EVIDENCE_ESTABLISHMENT_REPORT.md:
   pnpm NOT_ESTABLISHED, Go NOT_GENERATABLE, cargo metadata NOT_GENERATABLE
   — shim present, no default toolchain, .NET NOT_GENERATABLE/NOT_
   ESTABLISHED, Gradle third-project NOT_RUN — protected-repo write or
   wrapper download required; preserved mockito/micrometer evidence
   hash-recorded); §5 gates run (V-027 preflight battery + V-028 end-state
   git/spot verification); §6 independent review = separate read-only
   agent fact-check **CONSISTENT 20/20 PASS**; F-RG-1 implementation
   review PENDING_INDEPENDENT_REVIEW; §7 residual pointers inventoried
   (no deletions); §8 ledgers synced (D-035, V-027, V-028); §9
   OVERNIGHT_MASTER_EXECUTION_REPORT.md delivered.
2. Overnight run repo impact: ZERO source/test/fixture changes, ZERO
   commits, ZERO branches created; worktree ends exactly as it started
   (HEAD `3fbc317dfbef917ca7205059f81bbbe33936a744` on
   feature/r2-multiecosystem-graph; the pre-existing 7 dirty/untracked
   entries preserved byte-identical).
3. Exact next action: awaiting explicit approval — (a) F-RG-1
   implementation authorization (priority 2; readiness package complete),
   (b) hygiene backlog items B-1..B-7 (each needs its own authorization),
   (c) production/push decision, (d) R3. No work may start without
   separate approval. NO push, NO deployment, NO production, NO R3.

## F-RG-1 implemented (2026-11-17, authorized) — most recent state

1. F-RG-1 (Gradle conflict+elision combo) IMPLEMENTED per the approved
   proposal on SEPARATE branch `fix/rg1-gradle-conflict-elision` @
   **`20542e319e4c102163ecb04cc30ca258cf33bc82`** (single commit from the
   verified feature HEAD `3fbc317`; exactly the 3 authorized files
   +447/−17: gradle.py, tools/oracle_gradle.py,
   tests/test_lock_graph_gradle.py). Deliverable:
   F_RG_1_IMPLEMENTATION_REPORT.md + frg1/REVIEW_PACKAGE.md; evidence
   audit_output/frg1/.
2. Scope: paired selected-side marker strip (VERIFIED at the CLEAN
   selected version + conflict_resolved + subtree_elided + fingerprint;
   O-RG-1 oracle mirrored independently); §2.5 unknown-marker strict-
   unparseable; §2.2 star-only-selected requested-but-unresolved; F-RG-2
   platform path and (c)/(n) semantics byte-unchanged (M8 pin).
3. Red-first: 8 failed / 52 passed exactly as designed. Genuine
   two-direction on the ACTUAL pre-fix payload (captured at red,
   byte-embedded + JSON preserved): rejected exit 1 / accepted exit 0 at
   unit AND real-report level. Gates ALL green: gradle 60/60; ReDoS
   25/25; W1 43/43; npm `67e638d8`; targeted driver 13/13; mockito exact
   103/103 (0 WRONG / 0 MISSING); micrometer FIRST-EVER exact oracle
   agreement 516/516 exit 0 (the modulo-F-RG-1 standing limitation is
   CLOSED); downstream zero-leak both; full regression 27/5,069/67
   (20:33) identities 27/27 `f62c7e25` byte-identical (5,058+11 exact).
4. State: worktree on fix/rg1-gradle-conflict-elision @ `20542e3`;
   feature/r2-multiecosystem-graph UNTOUCHED @ `3fbc317`; dirty state
   preserved; commit = exactly the 3 authorized files. NO integration,
   NO push.
5. Exact next action: independent review of `20542e3` (review-then-
   integrate applies), then separate integration approval. No work may
   start without approval.

## F-RG-1 independent review ACCEPTED (2026-11-17) — most recent state

1. Independent read-only review of `20542e3` DELIVERED
   (FRG_1_INDEPENDENT_REVIEW.md, evidence audit_output/frg1_review/):
   verdict **ACCEPTED** (D-037, V-030). Key reproductions: red-first
   7/52/1 in a temp worktree at `3fbc317` (reconciled with the 8-red
   delivery set via the corpus-dependent M7); delta accounting — only the
   25 F-RG-1 combo identities changed on both real reports ((c) 24=24 +
   3=3 byte-identical); line accounting 1,710/1,710 + 462/462, 0
   unclassified, 54/54 combo lines verified 4 ways; mockito 103/103
   exact; micrometer first exact agreement 516/516 exit 0 reproduced;
   three-way identity match `f62c7e25`. Findings R1–R5 all Info,
   non-blocking. Verdict does NOT authorize integration/push/production/
   R3.
2. State: worktree on fix/rg1-gradle-conflict-elision @ `20542e3`;
   feature/r2-multiecosystem-graph @ `3fbc317` untouched. NO push.
3. Exact next action: awaiting explicit approval — (a) FF integration of
   `20542e3` into the feature line, (b) hygiene backlog B-1..B-7, (c)
   production/push decision, (d) R3. No work may start without
   approval.

## F-RG-1 FF integration delivered (2026-11-17) — most recent state

1. Explicitly authorized strict fast-forward EXECUTED AND VERIFIED:
   feature/r2-multiecosystem-graph @
   **`20542e319e4c102163ecb04cc30ca258cf33bc82`** (git merge --ff-only
   from `3fbc317`; NO merge commit; trees identical; exactly 3 files
   +447/−17; rev-list 3fbc317..HEAD = 1). The R2 feature line now carries
   F-RG-1 on top of F-RG-2 + the F-R3 series + R2.6.1/R2.6.2/H1.
2. Post-integration gates ALL GREEN, NO deviations: gradle 60/60;
   ReDoS 25/25; targeted driver 13/13 (oracle two-direction 1/0, W1
   43/43, npm `67e638d8` byte-exact, zero-leak); real-project recon —
   mockito 103/0/0, micrometer 516/0/0 ORACLE PASS; full-pipeline PASS
   (CDX/SPDX 0, join npm-only); full regression 27/5,069/67 (20:33)
   identities 27/27 **`f62c7e25` byte-identical four-way** (FF ==
   baseline == implementation == review); dirty state byte-identical;
   0 remote refs contain the commit (NO push). Deliverable:
   F_RG_1_FAST_FORWARD_INTEGRATION_REPORT.md (evidence audit_output/
   frg1_ff/). Ledgers D-038/V-031.
3. State: worktree on feature/r2-multiecosystem-graph @ `20542e3`;
   fix/rg1-gradle-conflict-elision residual pointer @ `20542e3`
   (disposition = separate approval). NO push, NO production, NO R3.
4. Exact next action: awaiting explicit approval — (a) hygiene backlog
   B-1..B-7 (per-item), (b) production/push decision, (c) R3, (d)
   residual branch dispositions. No work may start without approval.

## B-1 FF integration delivered (2026-11-17) — most recent state

1. B-1 (diagnostic truncation remediation, `f100e3e493719a79d0901117cf0
   89732475badf8`; review ACCEPTED_WITH_DISCLOSED_LIMITATIONS)
   FF-INTEGRATED into feature/r2-multiecosystem-graph via strict
   `git merge --ff-only` (exit 0, NO merge commit, tree identical,
   exactly 1 commit). Deliverable:
   B1_FAST_FORWARD_INTEGRATION_REPORT.md (evidence audit_output/b1_ff/).
2. Gates: B-1 7/7; gradle 60/60; ReDoS 25/25 clean; targeted 13/13; W1
   43/43; npm `67e638d8` byte-exact; mockito 103/0/0 + micrometer 516/0/0
   ORACLE PASS; zero-leak; **regression 27/5,077/66 — ONE DISCLOSED
   DEVIATION vs expected 5,076/67** (skip→pass promotion; identities
   27/27 `f62c7e25` byte-identical SEVEN-WAY; exact flipped test pending
   `-rs` characterization). Census erratum R1 on the record (11 oracles /
   38 numeric / 8 variable / 65 total / 33+32); R2 behavioral-coverage
   disclosure; R3 cache history 3c14fdda→4d85afbc→ff90f36a (status
   byte-identical); R4 S3 event preserved, **B-4 OPEN**; R5 count
   deviation.
3. Ledgers synced D-039/V-032; worktree on feature branch @ `f100e3e`;
   fix/b1-diagnostic-truncation residual pointer (disposition = separate
   approval). NO push, NO production, NO B-2..B-7, NO R3.
4. Exact next action: awaiting explicit approval — (a) B-2..B-7
   per-item, (b) B-4 study / `-rs` characterization, (c) production/push
   decision, (d) R3. No work may start without approval.
