# OVERNIGHT_PREFLIGHT_REPORT.md

**Task:** nov16task.md §1 — starting-state verification and baseline
recheck, 2026-11-16 (overnight run). **No source changes in this phase**
(all deliverables are reports/logs under `audit_output/overnight/preflight/`).

## 1. Starting state — verified, not assumed (21:47 IST)

| Check | Verified value |
|---|---|
| Worktree | `D:\Data\Code test\R-SecOpsX_P0_AUDIT` (V11 untouched throughout) |
| Branch | `feature/r2-multiecosystem-graph` |
| HEAD | `3fbc317dfbef917ca7205059f81bbbe33936a744` (F-RG-2, FF-integrated) |
| Ancestry (last 5) | `3fbc317` → `5f32431` (S2 v4) → `972fbe3` (S2 v3) → `3563a0e` (F-R3) → `3d1ec9c` (H1) — linear, matches the verified history |
| `git status --short --branch` | `## feature/r2-multiecosystem-graph` + the pre-existing 7 dirty/untracked entries (`M data/.vuln_cache.json`, `audit_output/`, `data/.intel_feed_cache.json`, `data/.maven_pom_cache.json`, `data/outputs/`, juice-shop zip, `p0_acceptance_out/`) — preserved, never reset/clean/stashed |
| Key files present | `F_RG_1_REMEDIATION_PROPOSAL.md`, `F_RG_2_FAST_FORWARD_INTEGRATION_REPORT.md` ✓ |
| Remote containment | `git branch -r --contains HEAD` = empty — **no audit commit on any remote ref; no push has ever occurred** |

Ledgers read in order per §1: PROJECT_SESSION_HANDOVER.md →
OVERNIGHT_EXECUTION_STATE.md → PROJECT_DECISION_LOG.md (D-001..D-034) →
PROJECT_VALIDATION_LEDGER.md (V-001..V-026), plus the F-RG-1 proposal,
F-RG-2 implementation/review/integration reports (all read in full this
run; state matched the handover exactly — no surprises).

## 2. Baseline recheck — ALL GATES REPRODUCED (raw logs in `audit_output/overnight/preflight/`)

| Gate | Expected | Observed | Exit | Evidence |
|---|---|---|---|---|
| Gradle suite | 49/49 | **49 passed** | 0 | `gradle_suite.txt` |
| ReDoS suite | 25/25 | **25 passed** | 0 | `redos_suite.txt` |
| Oracle two-direction | reject 1 / accept 0 | **exit 1 / exit 0** | ✓ | `oracle_reject.txt`, `oracle_accept.txt`, `gates_driver_stdout.txt` |
| W1 | 43/43 | **43/43, 0 wrong/missing/invented** | 0 | `w1_check.txt` |
| npm byte-stability | `67e638d8` | **`67e638d8` byte-exact** (double-run identical 3856; dedup 1928 == stored; fingerprints 1:1; content identical modulo source path) | 0 | `gates_driver_stdout.txt` |
| Downstream zero-leak | 0 CDX/SPDX gradle entries; probe constraint edge unchanged | **0 / 0; `('UNRESOLVED','GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY')` unchanged** | 0 | `gates_driver_stdout.txt` |
| Targeted driver total | 13/13 | **13/13 PASS, "ALL TARGETED GATES GREEN"** | 0 | `gates_driver_stdout.txt` |
| Real-report oracle (mockito) | identity-IDENTICAL 106/106; 0 WRONG / 2 MISSING (F-RG-1) | **IDENTICAL 106/106; 0 WRONG / 2 MISSING (marker tuples = F-RG-1, unchanged)** | ✓ | `real_report_stdout.txt` |
| Real-report oracle (micrometer) | 547 edges 493 VERIFIED; 0 WRONG; MISSING F-RG-1-attributable | **547 edges (493 VERIFIED, invalid_nodes 9, direct 305); 0 WRONG; 0 (c)/(n) deltas; 0 constraint-confidence mismatches; classification 5/5 visible attributable, unexplained 0** | 0 | `real_report_stdout.txt` |
| Full regression | 27 / 5,058 / 67 | **27 failed / 5,058 passed / 67 skipped in 1214.16s (20:14)** | 1 (= the registered failures, as at every baseline run) | `full_regression.log` |
| Failure identities | 27/27, `f62c7e25` | **27 IDs, sha256 `f62c7e25`, byte-identical to the stored baseline** (`h1_ff/logs/ff_failure_ids_norm.txt`) | ✓ | `failure_ids_norm.txt` |

**PREFLIGHT VERDICT: baseline fully reproduced at `3fbc317`; no
deviations; the overnight plan may proceed on this verified state.**

## 3. Commands recorded (per nov16task §5 discipline)

Working directory for every command: `D:\Data\Code test\R-SecOpsX_P0_AUDIT`.
Start/end times, exit codes and raw outputs are embedded in the cited log
files (each log carries the driver timestamp header and the exit code was
captured at invocation: GRADLE_EXIT=0, REDOS_EXIT=0, DRIVER_EXIT=0,
REAL_EXIT=0, REGRESSION_EXIT=1 — the documented baseline exit).

## 4. Authorization-gate outcomes carried into the plan

- **F-RG-1 implementation: NOT authorized** (absent from nov16task.md §2
  unconditional text and from decision ledger D-001..D-034) → preparation
  only; see `F_RG_1_OVERNIGHT_READINESS_REPORT.md` (READY_FOR_AUTHORIZATION).
- No code changed during the overnight run; §5 end-state gates therefore
  reference this preflight battery plus a fresh end-state git/spot
  verification (see OVERNIGHT_MASTER_EXECUTION_REPORT.md §5).
