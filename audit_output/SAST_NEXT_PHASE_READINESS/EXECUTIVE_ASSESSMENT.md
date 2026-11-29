# EXECUTIVE_ASSESSMENT.md — SAST Next-Phase Readiness & Prioritization

**Repo:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` · **Branch:** `feature/r2-multiecosystem-graph` · **HEAD:** `993f6b8…`
**Date:** 2026-11-18 · **Mode:** READ-ONLY planning & assessment. No implementation, no commit.
**Verdict:** `READINESS_REVIEW_COMPLETE_WITH_LIMITATIONS` (limitations = D3/D5 unverified behavior + suite not re-run; both disclosed, neither affects the recommendation)

---

## 1. Bottom line

After the Option B synthetic-fixture governance work (committed at `993f6b8`), the **highest-value, technically justified next SAST improvement is a bounded Windows/PowerShell slice (task `C2-WIN`)**. This is recommended first because it closes a **genuine, code-verified detection blind spot** — `.ps1/.psm1/.bat/.cmd/.vbs` files are entirely unscanned today — on a language class (PowerShell/Batch) that is among the most-abused in real intrusions. It is bounded, self-contained, and red-first testable. It is **not** chosen for being easy; it is chosen for security impact (wholesale false-negative surface) per unit of bounded effort.

**C2-WIN scope (three layers, do not conflate):**
- **A — File discovery + language mapping:** all five extensions (`.ps1`, `.psm1`, `.bat`, `.cmd`, `.vbs`) become scannable + language-mapped. *(in slice)*
- **B — PowerShell dangerous-execution detection:** the slice's detection deliverable. *(in slice)*
- **C — Batch + VBScript detection rules:** **NOT in this slice** — discovery only, no detection claim. *(deferred)*

So "Windows-script detection" in this slice = **PowerShell detection + all-five-extension discovery**. It does **NOT** mean complete Batch/VBScript detection coverage. Scanning **never executes scripts** (invariant).

---

## 2. Repository identity & baseline (verified)

- Root `D:/Data/Code test/R-SecOpsX_P0_AUDIT` · Branch `feature/r2-multiecosystem-graph` · HEAD `993f6b8255187775b195ef348ff6c994a1ed9737` · 310 commits · latest commit `test(sast): add portable synthetic prod-tree fixtures`.
- Working tree: 2 tracked modifications (excluded cache + overnight report, preserved), 155 untracked (preserved), stash intact. Full baseline in `BASELINE_VALIDATION_SUMMARY.md`.

## 3. Current SAST maturity (verified + inferred)

Mature on covered languages: declarative YAML rule engine (183 rules incl. migrated PHP webshell family), interprocedural Python taint, scoring + `--explain-score`, verdict arbitration, SARIF codeFlows, suppression handling (3 mechanisms), fail-closed report-audit gate, ground-truth recall invariants. Most P0/P1 foundational work is **committed and verified** (collection config, marker policy, dead-code fix, self-sbom, B8 audit gate, B6/E7 scoring, C1 PHP YAML, E1 codeFlows, B5 recall). See `BASELINE_VALIDATION_SUMMARY.md` §4/§7.

## 4. Verified completed capabilities (sample, directly verified in code)

- Declarative YAML rules + PHP webshell migration (`6e18771`) — kill switch preserved.
- SARIF `codeFlows`/`threadFlowLocations` from real taint data (`bc830c7`) — no invented locations.
- Scoring wired to `payload["scoring"]` + `--explain-score` (`12a17d8`).
- Audit-gate SAST invariants + full-suite fixture tests (`5476f3b`).
- Ground-truth recall invariants + named windows (`fe33c6b`).
- Interprocedural Python taint (bounded, caps, disclosed limits).

## 5. Remaining gaps (verified — see `SAST_REMAINING_GAP_MATRIX.csv`)

| Priority theme | Gap | Status |
|---|---|---|
| **Language coverage** | Windows/PowerShell/Batch/VBScript unscanned | **MISSING (verified)** |
| Correctness / FN risk | Incremental cache (E3) — no cross-scan cache | MISSING (verified) |
| Correctness | Stable finding IDs across repeated scans (B3) | PARTIAL |
| Workflow | Diff-based scanning (E2) — no `--diff-scan` + equality gate | PARTIAL |
| Suppression integrity | Stale/expiry/owner suppression detection (E4) | PARTIAL |
| Reporting | Telemetry p50/p95 + cache ratio (E6) | PARTIAL |
| Governance | Rule lifecycle states (C4) / rule-level ATT&CK+CAPEC (C5) | PARTIAL |
| Semantic | Property propagation (D3) / path sensitivity (D5) | NOT_STARTED / UNVERIFIED |
| Portability | Abs-path in 2 test files (G0-R5) | NEAR-COMPLETE |
| SARIF | Official schema not vendored (E1) | IMPLEMENTED w/ limitation |
| Config | Flag registry (C5-FLAG) | MISSING |
| API coverage | API Security Matrix (A1) | MISSING (deferred, needs flag registry) |
| Rust | span-layer + fuzz (A2) | PARKED (by design) |

## 6. Top five priorities — weighted scoring model (reproducible)

The ranking below uses a transparent **1–5 weighted model** (see `PRIORITIZED_TASK_BACKLOG.csv` for per-criterion scores; weights: Security impact 30%, Detection accuracy/FN reduction 25%, Architectural importance 15%, Testability 10%, Dependency readiness 10%, Implementation risk 10% where 5 = lowest risk). Rating definitions: **5** = exceptional/complete, **4** = strong, **3** = moderate, **2** = weak/limited, **1** = minimal/negative. Weighted total = Σ(score × weight), range 1.00–5.00.

| Rank | Task | Sec(30) | Det(25) | Arch(15) | Test(10) | Dep(10) | Risk(10) | **Weighted** |
|---|---|---|---|---|---|---|---|---|
| 1 | **C2-WIN** (PS detection + all-5-ext discovery) | 5 | 5 | 3 | 5 | 5 | 4 | **4.60** |
| 2 | **B3-ID** (stable finding IDs) | 4 | 4 | 5 | 5 | 5 | 4 | **4.35** |
| 3 | **E4-SUP** (suppression stale audit) | 3 | 4 | 3 | 5 | 5 | 5 | **3.85** |
| 4 | **E2-DIFF** (diff-scan + equality gate) | 3 | 3 | 4 | 4 | 4 | 3 | **3.35** |
| 5 | **E3-CACHE** (incremental cache) | 3 | 2 | 5 | 3 | 2 | 2 | **2.85** |

**Risk interpretation:** Implementation-risk score is risk-*oriented* (5 = lowest risk). E3-CACHE scores lowest on risk (2) and dependency readiness (2) — reflecting its HIGH invalidation/FN risk and missing parity corpus — which is exactly why its high architectural importance (5) does not carry it to the top. C2-WIN scores highest on security impact + detection (5/5) with high testability and ready dependencies.

**DISCLOSURE — model reorders ranks 2–5 vs. the earlier qualitative list.** The initial (qualitative) ordering was C2 / E3 / B3 / E2 / E4. The transparent weighted model produces **C2 / B3 / E4 / E2 / E3**. The top recommendation (C2-WIN) is unchanged, but B3-ID and E4-SUP rise while E3-CACHE falls to last — because E3's low detection-accuracy and dependency-readiness scores (FN risk + no parity corpus) outweigh its architectural value under the stated weights. **This reordering is disclosed and explained rather than hidden** (per the instruction not to manipulate scores to preserve a prior ranking). The scores justify the model's order as the ranked list. Rationale per task in `PRIORITIZED_TASK_BACKLOG.csv`.

## 7. Recommended first task & rationale

**C2-WIN** (full spec in `RECOMMENDED_FIRST_TASK_SPEC.md`; weighted score 4.60 = rank 1). Rationale: it is the only gap that is a **complete, high-attacker-value detection surface that is currently empty** (verified: `SCANNABLE_EXT`/`LANG_BY_EXT` lack PS/BAT/VBS; zero rules). PowerShell/Batch are top LOLBin/malware vectors, so the current state is a wholesale false-negative. Scope is **Layer A (all-five-extension discovery/mapping) + Layer B (PowerShell detection only)**; **Layer C (Batch/VBScript detection) is out of this slice** and not claimed. The slice is bounded, self-contained, red-first testable, and has low regression blast radius (additive + kill switch + never-execute-scripts invariant). It tops the weighted model on security impact + detection accuracy with ready dependencies. The task rule "do not select solely for ease" is respected: C2 is chosen for detection impact, not convenience.

**Baseline-aware regression acceptance:** The current historical baseline is **54 passed / 1 failed (`t118`, pre-existing CRLF/LF checkout artifact) / 1 skipped**. Acceptance is evaluated **by test identity**, not by aggregate count alone: every test that passed in the baseline must continue to pass; every new test must pass; no previously-passing test regresses. New tests are reported separately from baseline tests; an increased aggregate pass count from new tests is not a failure. The `t118` failure is reported separately as a known pre-existing result. Full-suite results are recorded at implementation time. Historical results are never represented as current execution results.

**Five-extension discovery (explicit independent testing):** Each of `.ps1` → `powershell`, `.psm1` → `powershell`, `.bat` → `batch`, `.cmd` → `batch`, `.vbs` → `vbscript` must be independently tested for: recognized by the file collector, present in the file index, correct language mapping. A test proving one extension does not cover the others. This is discovery/mapping (Layer A) only — **no Batch/VBScript security detection claim** in this slice.

## 8. Dependencies & risks (see `DEPENDENCY_AND_RISK_REGISTER.md`)

- C2-WIN: self-contained (needs only C4-compatible rule schema; no schema change). MEDIUM regression risk (new FPs on benign scripts) mitigated by negative fixtures + kill switch + never-execute-scripts invariant.
- E3-CACHE (rank 5): HIGH FN risk if invalidation is wrong → mandatory cold/warm byte-parity gate; low dependency readiness (no parity corpus).
- Ordering chains: C1→C2→C4/C5; C5-FLAG→A1; E3→E6; E2-equality-gate→E2-flag.
- No hard blocker for C2-WIN.

## 9. Explicitly deferred (with reasons)

Batch/VBScript detection rules (C2 Layer C), A1 API matrix (needs flag registry, multi-PR), D3/D5 (probe-first — behavior UNVERIFIED), C4/C5 (additive governance/mapping, after C1/C2), E6 (needs E3/E2), full E3 cache (rank 5 — design-first + parity corpus), Rust A2 (parked by design), SCA-class (out of scope).

## 10. Deliverables

All in `audit_output/SAST_NEXT_PHASE_READINESS/`:
- `EXECUTIVE_ASSESSMENT.md` (this)
- `SAST_REMAINING_GAP_MATRIX.csv`
- `PRIORITIZED_TASK_BACKLOG.csv`
- `RECOMMENDED_FIRST_TASK_SPEC.md`
- `DEPENDENCY_AND_RISK_REGISTER.md`
- `BASELINE_VALIDATION_SUMMARY.md`
- `SHA256SUMS.txt`

## 11. Limitations (disclosed)

- Full test suite **not re-run** (read-only planning); regression figures are historical.
- D3/D5 taint behavior **UNVERIFIED** (probe-first recommended before any claim).
- Gap-matrix rows outside the candidate areas were read but not each independently re-verified against code.
- `R-SecOpsX_V11` not accessed; protected root `reports/`, `quarantine/`, `backup/` contents not read.

## 12. Boundary

Read-only assessment. **No feature implemented. No commit. No remote operation.** The next phase (implementation of C2-WIN or any task) awaits explicit owner authorization.
