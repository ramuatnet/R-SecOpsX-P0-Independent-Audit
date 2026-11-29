# NORMALIZED FROZEN-CACHE BASELINE — FINAL REPORT

**Date:** 2026-11-19 · **Mode:** documentation of completed capture. Owner §1 disclosure requirement executed below.
**Status:** capture COMPLETE (except procedure 8's rust side, host-unavailable). Formal owner acceptance pending (owner §7).

## 1. Evidence index (deliverables 1–10 of the rerun authorization)

| # | Deliverable | Artifact |
|---|---|---|
| 1 | Complete normalized baseline evidence directory | this directory (`audit_output/b3id_phase_b_baseline_normalized/`) |
| 2 | Pin integrity verification | `PIN_MECHANISM.md` §4 + `04_integrity_PRE/POST.txt` (pin `9d7aa226…`, 122,555 B, git-tracked, HEAD-identical, unchanged after all runs) |
| 3 | Proof of actual pinned-cache consumption | `PIN_MECHANISM.md` §2–3 + `pin_activation_proof_{2a,2b,3}.json` (effective CACHE_FILE = pin, env=0, memo cleared, per run) |
| 4 | Complete pytest summary and traceback logs | `02_failure_summary.log` (2a, full output), `02_failures_short_tb.log` (2b, short tracebacks) |
| 5 | Complete skip identities | `03_skip_identities.log` (run 3, complete `-rs` output — **first-ever capture, closes N-6 prospectively**; 75 skips itemized) |
| 6 | Instruments 5–11 | `05_repeat_scan*.json` + `05_repeat_scan.json` (identical ✓), `06_worker_count*.json` + consolidated (identical ✓), `07_cross_cwd*.json` + consolidated (identical ✓), `08_cross_engine.json` (PARTIAL — see §4), `09_sarif_snapshot.json` (23 results, 23 fingerprints), `10_dedup_survivors.json` (23 survivors), `11_payload_parity.json` (multiset equal ✓, severity-sorted ✓) |
| 7 | F-1 reconciliation | `RECONCILIATION.md` (runs are NOT identical; both variances disclosed) |
| 8 | Start/end repository-state snapshots | `12_git_state_START.txt`, `12_git_state_END.txt` |
| 9 | Protected-file integrity comparison | `04_integrity_PRE.txt` == `04_integrity_POST.txt` byte-for-byte (pin, live cache, contract `8feae873…`, protected report) |
| 10 | Comparison vs the anomalous live-cache attempt | `COMPARISON_vs_ANOMALOUS_RUN.md` |
| 11 | Final recommendation | this report §5 |

## 2. Run-of-record and headline results

- **Run 2a = provisional run of record** (owner §2): `3 failed, 5,222 passed, 74 skipped` — the **three documented historical baseline identities** exactly; both anomalous SCA tests PASS.
- Run 2b preserved as supplementary evidence (adds the T116 variance); run 3 preserved (adds the skip-identity capture and the t119 variance).
- Instrument determinism: repeat-scan / worker-count / cross-CWD all byte-identical uid sequences; payload parity multiset-equal; SARIF fingerprints present for all results.

## 3. Mandatory variance disclosures (owner §1)

### 3.1 T116 — owner-accepted, disclosed

`test_t116_resource_limits.py::test_gate_cli_probes_all_enforcement_paths` failed in run 2b only. **PROBABLE environmental variance** (owner-accepted for this capture): one-shot best-effort watchdog injection with no retry and no Windows kernel backstop; `cpu_probe`'s designed hard-cap signature; micro-cause unresolved (probe execution not authorized). **Not absorbed silently; not represented as a confirmed defect-free environmental condition.** Full record: `T116_ROOT_CAUSE_INVESTIGATION.md` + `RECONCILIATION.md` §3.

### 3.2 t119 live-daemon skip flip — **PENDING OWNER RATIFICATION**

Run 3 skip count 75 vs 74: `test_t119_image_scan.py::test_live_docker_scan_of_own_image` skipped (`docker image inspect` rc≠0) — a live-daemon probe gated by host Docker state per its own docstring; passed in 2a/2b, skipped in run 3. Identified exactly (execution-order diff); mechanism established; **outside the T116-only approval** → submitted for ratification at formal acceptance. **Not absorbed silently.** See `RECONCILIATION.md` §4.

## 4. Procedure 8 deviation (disclosed)

Cross-engine comparison is **PARTIAL**: the Rust engine extension is not built on this host (`RuntimeError`, `scanner/rust_engine.py:115`) — the same documented condition behind the 22+ Rust skip identities in the `-rs` capture (contract risk R-B7 pre-existing). Sast side captured (23 uid rows); survivor comparison **NOT ESTABLISHED on this host**. No build attempted (unauthorized).

## 5. Final recommendation

# **ACCEPTABLE — WITH DISCLOSED VARIANCES, subject to owner ratification of the t119 skip-flip variance**

Basis: the frozen-pin capture restored the documented baseline identity set exactly; both anomalies of the live-cache attempt are gone and root-caused; the pinned advisory state is proven identical across all runs; zero cache side effects; instrument determinism established; skip identities captured for the first time. The two variances are host-environment classes with established mechanisms and are fully disclosed — T116 already owner-accepted; t119 requires the same treatment.

- If the owner **ratifies** the t119 variance → the baseline is **ACCEPTABLE** as captured (2a = run of record; 2b/3 supplementary).
- If the owner **declines** to ratify → disposition becomes **REVIEW REQUIRED** (the run-3 skip delta would need re-disposition before acceptance).

## 6. Boundary statement

This report authorizes nothing. Formal baseline acceptance (owner §7.3) and a separate Phase B coding authorization remain outstanding. All preservation requirements honored: anomaly evidence, all three suite logs, all three activation proofs, T116 investigation, pin, and contract hash preserved; no source/test modifications; no git operations; V11 not accessed.
