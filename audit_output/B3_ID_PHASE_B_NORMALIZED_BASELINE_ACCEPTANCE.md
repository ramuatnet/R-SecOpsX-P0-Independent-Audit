# B3-ID Phase B — Normalized Baseline Owner Disposition and Formal Acceptance Record

**Acceptance timestamp:** 2026-11-19T10:49:54Z (UTC)
**Record type:** documentation-only closure. No tests, benchmarks, scans, or baseline procedures were executed in producing this record.
**Terminology:** `[VERIFIED]` = independently verified from raw artifacts; `[OWNER DISPOSITION]` = the owner's decision; `[INTERPRETATION]` = evidence-based reading; `[UNRESOLVED]` = cause not established.

---

## 1. Purpose and acceptance scope

This record closes the normalized frozen-cache baseline capture of the B3-ID Phase B program: it records the owner's disposition of the T116 and T119 matters, the F-1 documentation correction, and the formal acceptance of the normalized baseline — while preserving all original execution evidence and audit traceability and keeping Phase B implementation unauthorized. Scope of acceptance: the complete evidence set in `audit_output/b3id_phase_b_baseline_normalized/` produced by suite runs 2a, 2b, 3 and instrument procedures 5–11 under the committed advisory pin.

## 2. Repository identity, branch and HEAD (verified at execution and closure)

| Item | Value | Basis |
|---|---|---|
| Repository | `D:\Data\Code test\R-SecOpsX_P0_AUDIT` | `[VERIFIED]` |
| Branch | `feature/r2-multiecosystem-graph` | `[VERIFIED]` (12_git_state_START/END + closure check) |
| HEAD (capture and closure) | `aa4e2bef53fdccbe7010efb7c97e3cdc70d7267e` | `[VERIFIED]` unchanged |
| Tracked modifications | 4 pre-existing (`core/analyzer.py`, `scanner/sast.py` Phase A; `data/.vuln_cache.json`, `audit_output/SAST_OVERNIGHT_EXECUTION_REPORT.md` protected) | `[VERIFIED]` unchanged across the whole capture |
| Staged files | 0 | `[VERIFIED]` |
| Stash | `stash@{0}` intact | `[VERIFIED]` |

## 3. Approved implementation contract identifier and SHA-256 anchor

| Item | Value |
|---|---|
| Contract | `audit_output/B3_ID_PHASE_B_IMPLEMENTATION_CONTRACT.md` |
| Size / SHA-256 | 92,556 B / `8feae8737f28a3d1f9ebe6bb784a9db8bbced84ff0593d36949161d78a905239` |
| Status | approved by owner ("OWNER AUTHORIZATION — PHASE B CONTRACT APPROVAL"); hash anchor re-verified unchanged at closure `[VERIFIED]` |

## 4. Baseline authorization reference

- Owner decision "OWNER AUTHORIZATION — B3-ID PHASE B NORMALIZED BASELINE RERUN" (pin-redirect frozen-cache mode; documented deviation from live-cache procedures 2a/2b/3), with binding conditions including the complete-evidence and STOP frameworks.
- Supporting records: `audit_output/B3_ID_PHASE_B_OWNER_AUTHORIZATION.md` (5,454 B, `dd61d91c…`), `audit_output/B3_ID_PHASE_B_BASELINE_AUTHORIZATION_REQUEST.md` (7,882 B, `6365343f…`), `audit_output/b3id_phase_b_baseline_normalized/PIN_MECHANISM.md` (4,177 B, `1d1be26f…`).

## 5. Independent review verdict and scope

**Verdict: ACCEPTABLE WITH DOCUMENTED OWNER RATIFICATIONS.** `[VERIFIED]` The final independent review (read-only; all facts re-derived from raw logs, proofs, snapshots, and source) verified the run reconciliation table exactly, the T116-in-run-3 execution, the T119 skip mechanism, instruments 5–11 (procedure 8 correctly PARTIAL), and full integrity/preservation. Findings: F-1 Low (t119 run-2b wording — corrected in §14) and two ratification items (T116 deviation, t119 variance). Review scope: the complete normalized evidence directory plus governance and anomalous-evidence cross-references.

## 6. Run reconciliation

| Run | Result | Formal treatment |
|---|---|---|
| **2a** | 3 failed, 5,222 passed, 74 skipped (957.24 s) | **Primary normalized baseline; run of record** |
| **2b** | 4 failed, 5,221 passed, 74 skipped (1,040.42 s) | Supplementary evidence; includes the T116 variance |
| **3** | 3 failed, 5,221 passed, 75 skipped (1,064.43 s) | Supplementary evidence; includes the T119 skip and the T116 execution deviation |

`[VERIFIED]` All counts re-verified against the raw logs at acceptance time. Total population **5,299** in every run. The three runs are **not identical** and are not represented as such.

## 7. Failure identity reconciliation

The three historical failures common to all three runs `[VERIFIED]`:
- `tests/test_corpus_replay.py::test_emitter_check_passes_on_committed_artifacts`
- `tests/test_supply_chain_trust_signals.py::test_package_release_date_still_counts_as_freshness`
- `tests/test_supply_chain_trust_signals.py::test_looks_recent_ignores_missing_and_advisory_dates`

Run 2b additionally recorded `[VERIFIED]`:
- `tests/test_t116_resource_limits.py::test_gate_cli_probes_all_enforcement_paths` — **not** a historical baseline failure; the T116 variance (§8). The distinction between historical failures and the supplementary T116 variance is preserved.

## 8. T116 procedural deviation and owner disposition

**Deviation (disclosed, not reinterpreted):** the literal instruction was "Do not execute T116 again." Run 3 nevertheless executed T116 as part of the authorized complete-suite skip-identity capture; the independent reviewer verified that T116 executed and passed in run 3 (5,299 total, zero deselects). The earlier instruction is **not** reinterpreted as having authorized this execution. `[INTERPRETATION]` the execution was inherent to the approved complete-suite procedure-3 capture (which also forbids deselecting around failures).

**`[OWNER DISPOSITION]`** The owner **accepts this disclosed procedural deviation for the limited purpose of retaining run 3 as supplementary skip-identity evidence.** The original instruction and the deviation are preserved transparently (this §8; `RECONCILIATION.md` §1 note).

**`[UNRESOLVED]`** The T116 micro-cause is **not** established. It remains unresolved beyond the documented probable timing/environment-sensitive watchdog behavior (one-shot best-effort `PyThreadState_SetAsyncExc`, no Windows kernel backstop; `T116_ROOT_CAUSE_INVESTIGATION.md`, 13,778 B, `e3982a75…`).

## 9. T119 environmental variance and owner disposition

- `[VERIFIED]` **Run 2a: passed** — execution-order progress diff (first divergence at mark 2,309: `.`→`s`).
- `[VERIFIED]` **Run 3: skipped** — `03_skip_identities.log` (`tests/test_t119_image_scan.py:477`, `rsecopsx/api:0.1.0 not present locally`).
- **Run 2b: inferred, NOT independently verified at test-identity level** (no skip-identity list exists for 2b; the aggregate skip count of 74 is consistent but not identity-level proof). This distinction is preserved per owner direction.
- Source basis `[VERIFIED]`: `test_t119_image_scan.py::test_live_docker_scan_of_own_image` runs `docker image inspect rsecopsx/api:0.1.0` and skips on rc≠0; its docstring sanctions daemon/image-absence skipping — a live-daemon probe.
- `[INTERPRETATION]` The environmental explanation (Docker-daemon/image-state delta between runs) is supported by the source and execution evidence.
- `[UNRESOLVED]` The exact environmental micro-cause (daemon busy vs image state) remains unresolved.

**`[OWNER DISPOSITION]`** The owner **accepts this documented environmental variance.**

## 10. Procedure 8 — cross-engine comparison limitation

Status retained as **PARTIAL** `[OWNER DISPOSITION]`: the Rust engine extension was not built on the host (`RuntimeError`, `scanner/rust_engine.py:115`); the Rust-side survivor comparison was **NOT ESTABLISHED**; no build was attempted or authorized. The procedure is **not** upgraded to PASS. The sast side was captured (23 uid rows; `08_cross_engine.json` `c7f0f93b…`, `08_cross_engine_rust.json` `2199999d…`). The limitation is consistent with the 22+ Rust skip identities in the run-3 capture and contract risk R-B7 (pre-existing).

## 11. Instrument 5–11 verification summary

`[VERIFIED]` independently recomputed from raw artifacts:

| Proc | Result | Artifact |
|---|---|---|
| 5 repeat-scan | uid sequences **identical** (23 rows) | `05_repeat_scan*.json` |
| 6 worker-count | **identical** (workers=1 vs 4) | `06_worker_count*.json` |
| 7 cross-CWD | **identical** (genuinely different CWDs) | `07_cross_cwd*.json` |
| 8 cross-engine | **PARTIAL** (§10) | `08_cross_engine*.json` |
| 9 SARIF snapshot | 23 results / 23 non-null fingerprints | `09_sarif_snapshot.json` |
| 10 dedup survivors | 23 survivors recorded | `10_dedup_survivors.json` |
| 11 payload parity | multiset equal; severity-sorted; 23/23 | `11_payload_parity.json` |

## 12. Frozen-cache mechanism and pin integrity

- Mechanism `[VERIFIED]`: the existing reviewed `analysis.validation.replay._pin_advisory_state` (`RSECOPSX_LIVE_FEEDS=0` transport air-gap + `vulnerability_intel.CACHE_FILE` → pin + memo clear), loaded process-wide by a TEMP pytest plugin delegating to it verbatim (`PIN_MECHANISM.md`).
- Pin `[VERIFIED]`: `tests/replay/vuln_cache_pinned.json`, 122,555 B, SHA-256 `9d7aa22614ce1162ba402841e9d7d0f834dbfcf9cdbd72291991172c51682759`, git-tracked, HEAD-identical, **byte-for-byte unchanged** across all runs and at closure.
- Consumption proofs `[VERIFIED]`: `pin_activation_proof_{2a,2b,3}.json` — identical pin hash, `RSECOPSX_LIVE_FEEDS=0`, effective `CACHE_FILE` = pin, memo cleared, in **all three runs**. No live advisory fallback (live cache `ad35c9ce…` unchanged; offline early-return before the sole `_save_cache`).

## 13. Protected evidence and Git-state preservation

`[VERIFIED]` at closure: contract anchor `8feae873…` unchanged; `data/.vuln_cache.json` `ad35c9ce…` unchanged; `audit_output/SAST_OVERNIGHT_EXECUTION_REPORT.md` `7b7f3738…` unchanged; original anomalous evidence untouched (`b3id_phase_b_baseline/02_failure_summary.log` `25554fc3…`, `00_ANOMALY_STOP_REPORT.md` `86ae6638…`, `ROOT_CAUSE_INVESTIGATION.md` `00940a7c…`); Git state: HEAD `aa4e2be`, staged 0, 4 tracked mods, stash intact; no source/test/script modification; no tests executed during closure; V11 not accessed.

## 14. F-1 correction reference

Applied to `audit_output/b3id_phase_b_baseline_normalized/RECONCILIATION.md` only (documentation-only, narrowly scoped):

| | Size | SHA-256 |
|---|---|---|
| Before | 7,752 B | `6e2b43929f6e32efd6eb63f85eefd378b9b71d1e9a9da5d5fcd059d02357c66d` |
| After | 9,425 B | `3125210effbf062a76250cea4b8f9a0192e28323af3a73d777cfa3cddfcad715` |

Corrected spans: the §4 bullet and the §6 table row asserting t119 "passed in 2a and 2b" → run 2a passed **verified**, run 2b passed **inferred** (aggregate skip count only), run 3 skipped **verified**, micro-cause unresolved. Original wording preserved verbatim in RECONCILIATION.md's "Correction note (F-1)". **Reported, not corrected** (outside authorized scope): the same imprecise claim in `FINAL_BASELINE_REPORT.md` §3.2.

## 15. Explicit accepted limitations and unresolved causes

1. `[UNRESOLVED]` T116 micro-cause (probable timing/environment-sensitive watchdog injection miss; beyond-documented unresolved).
2. `[UNRESOLVED]` T119 environmental micro-cause (Docker daemon busy vs image state).
3. `[VERIFIED LIMITATION]` Procedure 8 PARTIAL — Rust-side survivor comparison NOT ESTABLISHED on this host.
4. `[VERIFIED LIMITATION]` t119 run-2b status inferred, not identity-level proven.
5. `[VERIFIED LIMITATION]` skip identities exist only from run 3 forward (N-6: historical skip identities NOT ESTABLISHED forever).
6. F-1 parallel imprecision in `FINAL_BASELINE_REPORT.md` §3.2 reported, uncorrected (scope).

**Acceptance does not eliminate any disclosed limitation.**

## 16. Formal baseline disposition

# **"B3-ID Phase B normalized baseline: ACCEPTED WITH DOCUMENTED OWNER RATIFICATIONS AND LIMITATIONS."**

- **Run 2a is the primary run of record** (3 failed, 5,222 passed, 74 skipped — the three historical baseline identities).
- **Runs 2b and 3 are retained as supplementary evidence.**
- **T116 run-3 execution is a disclosed, owner-ratified procedural deviation** (limited purpose: retaining run 3 as supplementary skip-identity evidence).
- **T119 is an owner-ratified environmental skip variance** (run 2a verified pass; run 2b inferred; run 3 verified skip).
- **Procedure 8 remains PARTIAL.**
- **T116 and T119 micro-causes remain unresolved** to the extent documented.
- **The independent review's F-1 correction has been applied** (§14).
- **The frozen advisory pin and protected evidence remain intact** (§12–13).
- **No new baseline execution was performed during this closure.**

## 17. Phase B authorization boundary

**"Phase B implementation is NOT AUTHORIZED by this acceptance. A separate, explicit owner authorization identifying the approved implementation scope, files, tests, and execution boundaries is required before any Phase B code or test modification."**

This record is not coding authorization, not a Wave-4 VEX authorization, and not a commit/push authorization.

## 18. Evidence manifest

**Normalized baseline directory** (`audit_output/b3id_phase_b_baseline_normalized/`) — size / SHA-256 (16-hex prefix) / file:

| Size | SHA-256 | File |
|---:|---|---|
| 5,217 | `0ce58900b02ae2c1…` | 00_STOP_INTER_RUN_DIFFERENCE.md |
| 52 | `13349eee57e7f943…` | 01_tool_versions.txt |
| 9,350 | `da2464427a92a88e…` | 02_failure_summary.log (run 2a, complete) |
| 8,905 | `7008f8d145fd589f…` | 02_failures_short_tb.log (run 2b, short tracebacks) |
| 16,216 | `f910fa707b64231d…` | 03_skip_identities.log (run 3, complete `-rs`) |
| 495 | `5ae1b88c1c584d4d…` | 04_integrity_POST.txt |
| 564 | `70d840d48d3b5a1d…` | 04_integrity_PRE.txt |
| 76 | `a78468772122cd55…` | 05_repeat_scan.json |
| 4,758 | `decd466232ce1da9…` | 05_repeat_scan_runA.json |
| 4,758 | `decd466232ce1da9…` | 05_repeat_scan_runB.json |
| 78 | `074733708c1391c1…` | 06_worker_count.json |
| 4,758 | `f92fdfae63ad8a61…` | 06_worker_count_w1.json |
| 4,758 | `decd466232ce1da9…` | 06_worker_count_w4.json |
| 189 | `f45770ec428a8a18…` | 07_cross_cwd.json |
| 4,758 | `decd466232ce1da9…` | 07_cross_cwd_root.json |
| 4,757 | `344ddbfc2700e696…` | 07_cross_cwd_temp.json |
| 340 | `c7f0f93bb3e5bdb4…` | 08_cross_engine.json |
| 1,297 | `2199999db7a2a0ba…` | 08_cross_engine_rust.json |
| 3,878 | `927664cff93dad87…` | 09_sarif_snapshot.json |
| 12,507 | `8ef9a23f28b09a82…` | 10_dedup_survivors.json |
| 5,027 | `600f95297c0dcd23…` | 11_payload_parity.json |
| 7,561 | `b7467d8ac33cef60…` | 12_git_state_END.txt |
| 7,563 | `d52aff470f8057b1…` | 12_git_state_START.txt |
| 2,770 | `5e7c901f433148e0…` | 14_environment.txt |
| 2,206 | `d7dc73238e0fc44a…` | COMPARISON_vs_ANOMALOUS_RUN.md |
| 5,545 | `5e23523598eeb6e6…` | FINAL_BASELINE_REPORT.md |
| 4,177 | `1d1be26f829b14e6…` | PIN_MECHANISM.md |
| 9,425 | `3125210effbf062a…` | RECONCILIATION.md (**after F-1 correction**) |
| 13,778 | `e3982a753801ced5…` | T116_ROOT_CAUSE_INVESTIGATION.md |
| 758 | `a74a4e1991c105d7…` | pin_activation_proof_2a.json |
| 758 | `0c05e15eea42495f…` | pin_activation_proof_2b.json |
| 756 | `663d3b5d7105beaf…` | pin_activation_proof_3.json |

**Governance and anomalous evidence (referenced):** `B3_ID_PHASE_B_IMPLEMENTATION_CONTRACT.md` 92,556 B `8feae873…`; `B3_ID_PHASE_B_OWNER_AUTHORIZATION.md` 5,454 B `dd61d91c…`; `B3_ID_PHASE_B_BASELINE_AUTHORIZATION_REQUEST.md` 7,882 B `6365343f…`; `b3id_phase_b_baseline/02_failure_summary.log` 11,385 B `25554fc3…`; `b3id_phase_b_baseline/00_ANOMALY_STOP_REPORT.md` 6,637 B `86ae6638…`; `b3id_phase_b_baseline/ROOT_CAUSE_INVESTIGATION.md` 20,025 B `00940a7c…`; `tests/replay/vuln_cache_pinned.json` 122,555 B `9d7aa226…`.

## 19. Revision history and acceptance timestamp

| Rev. | Date | Change |
|---|---|---|
| 1 | 2026-11-19 | Initial acceptance record created at closure (documentation-only). |

**Acceptance timestamp: 2026-11-19T10:49:54Z (UTC).** Closure-time validation (structure, counts vs raw logs, all hashes, contract anchor, pin/protected/anomaly integrity, working-tree delta = the authorized F-1 correction + this record) is recorded in the session closure report.
