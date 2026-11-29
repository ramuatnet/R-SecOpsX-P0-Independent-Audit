# B3-ID Phase B — Baseline-Capture Authorization Request

**Date:** 2026-11-19
**Repo:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` — branch `feature/r2-multiecosystem-graph`
**HEAD at request:** `aa4e2bef53fdccbe7010efb7c97e3cdc70d7267e` (verified)
**Status:** **REQUEST — baseline capture NOT YET AUTHORIZED.** This document requests the next separate authorization under the approved contract.
**Authority basis:** `audit_output/B3_ID_PHASE_B_OWNER_AUTHORIZATION.md` (contract APPROVED, SHA-256 `8feae873…`, R-6/R-7 accepted; "The next step is to prepare the baseline-capture authorization request under the approved contract").
**Governing document:** `audit_output/B3_ID_PHASE_B_IMPLEMENTATION_CONTRACT.md` (approved, unmodified) — §9 is the authoritative procedure definition; this request restates it for approval convenience and adds only the owner-mandated F-1 reconciliation.

---

## 1. Objective

Authorization to **execute the 14-procedure Phase B baseline capture** (contract §9) and write its evidence to `audit_output/b3id_phase_b_baseline/`, against the working tree as accepted (`aa4e2be` + Phase A files), **BEFORE any Phase B source change**. The baseline is the comparison anchor for every subsequent wave gate (G1–G13) and the full-regression failure-identity diff.

## 2. Exact procedures to be executed (contract §9 — restated verbatim-in-intent)

| # | Capture | Command / procedure | Artifact(s) |
|---|---|---|---|
| 1 | Tool versions | `python --version && python -m pytest --version` | `01_tool_versions.txt` |
| 2a | Full totals + failure node IDs | `python -m pytest -q -rf > audit_output/b3id_phase_b_baseline/02_failure_summary.log 2>&1` | `02_failure_summary.log` (complete output; console excerpt optional, NOT the artifact) |
| 2b | Tracebacks | `python -m pytest -q --tb=short -rf > audit_output/b3id_phase_b_baseline/02_failures_short_tb.log 2>&1` | `02_failures_short_tb.log` (stdout+stderr) |
| 3 | Full skip identities + reasons | `python -m pytest -q -rs > audit_output/b3id_phase_b_baseline/03_skip_identities.log 2>&1` | `03_skip_identities.log` (COMPLETE `-rs` output — all skip node IDs + reasons; closes N-6 prospectively) |
| 4 | Protected-file hashes | sha256 of `data/.vuln_cache.json` + `audit_output/SAST_OVERNIGHT_EXECUTION_REPORT.md` | `04_protected_hashes.txt` |
| 5 | Repeated-scan comparison | two scans of the corpus subset → sorted `(rule_id,file,line,finding_uid)` lists → diff | `05_repeat_scan.json` (expect byte-identical) |
| 6 | Worker-count comparison | same with `workers=1` vs `workers=4` | `06_worker_count.json` |
| 7 | Cross-CWD comparison | same pipeline from two CWDs (T4 harness) | `07_cross_cwd.json` |
| 8 | Cross-engine comparison | `scan_directory` vs `rust_engine.scan_directory` on the same fixture | `08_cross_engine.json` (rust S1 absence = pre-existing FACT, not a regression) |
| 9 | SARIF snapshot | `build_sarif(payload)` → `partialFingerprints` per result | `09_sarif_snapshot.json` |
| 10 | Dedup membership + survivors | per fixture: survivors `(rule_id,file,line)` + occurrences + representative snippets | `10_dedup_survivors.json` (expect byte-identical post-implementation) |
| 11 | Full vs grouped payload parity | `payload["findings"]` vs `payload["grouped"]` multiset + bucket order | `11_payload_parity.json` |
| 12 | Git-state snapshot | `git rev-parse HEAD`, `git branch --show-current`, `git status --short` (staged must be empty), `git stash list`, relevant untracked file list | `12_git_state.txt` (baseline INVALID unless captured against this exact state) |
| 13 | Evidence paths + reproduction | all artifacts under `audit_output/b3id_phase_b_baseline/<nn>_<name>.*` | `REPRODUCE.md` (every command verbatim, working directory, environment caveats) |
| 14 | Environment + timing caveats | `python --version`, `pip freeze`, CPU/core count, relevant env vars + execution parameters | `14_environment.txt`; CPU/thread-serialization rule stated in REPRODUCE.md |

**Plus owner-mandated reconciliation (F-1 disposition) — see §3.**

Expected run shape (NOT an acceptance criterion — actual counts govern, per contract C-8): roughly 5,222 passed / 3±1 failed (R-FR3-2 flake class) / 74 skipped; **actual** pass/fail/skip counts, failure node IDs + tracebacks, and skip node IDs + reasons are what gets recorded; any variance is compared with the captured baseline and classified by evidence.

## 3. F-1 reconciliation requirement (owner disposition: "retain procedure; transparently reconcile")

The approved procedure runs the suite **twice** (2a summary run, 2b traceback run). The two runs can legitimately disagree on the timing-sensitive `test_redos_budget.py::test_fr3_s2_one_spinner_thread_envelope` (R-FR3-2 environmental class). Therefore:

- **RECONCILIATION.md** (or `02_reconciliation.log`) MUST be produced after both runs, comparing: total counts, failure node-ID sets, and skip counts between run 2a and run 2b.
- Any difference MUST be itemized and classified by evidence (expected class: the R-FR3-2 flake passing/failing between runs; anything outside that class triggers a STOP and written disposition before the baseline is presented for acceptance).
- The reconciliation artifact is part of the baseline evidence set presented for independent review.

## 4. Execution constraints

- **CPU/thread-serialization rule (contract §9 #14):** no concurrent heavy jobs during ANY pytest run; the redos S2 envelope test is timing-sensitive (R-FR3-2 class) and must never run alongside other load. Runs 2a, 2b, 3 are serialized with idle time between them.
- **Execution mode:** background execution (`run_in_background`, timeout 3000000) with direct commands; no nohup/bash -c wrapping (prior-session reliability finding).
- **Expected duration:** two full-suite runs (~30 min each) + one `-rs` run (~30 min) + instrument runs; total well within one session.
- **Ordering:** procedures 4 and 12 record state at capture time; procedure 12 is taken at the START (before runs) and RE-VERIFIED at the END; the baseline is invalid unless both snapshots match.

## 5. Evidence deliverables

`audit_output/b3id_phase_b_baseline/` containing: artifacts #1–#14 per §2, the F-1 reconciliation artifact (§3), and `REPRODUCE.md` (per-contract §9 #13: every command verbatim, working directory, environment caveats — any auditor can re-derive every artifact). The directory did not previously exist; nothing existing will be overwritten.

## 6. Preservation requirements during capture

- No source, test, or script modification of any kind (the baseline runs the suite as-is).
- Protected files re-hashed before and after (#4 + post-check); documented inherent test churn of `data/.vuln_cache.json` is recorded via the pre/post hashes (no direct modification by the capture).
- Working-tree state re-verified after capture: HEAD `aa4e2be`, branch, staged empty, 4 tracked mods, stash intact.
- The approved contract (hash anchor `8feae873…`) remains unmodified.

## 7. What this request does NOT authorize

- No Phase B source changes or coding (contract §13 inventory untouched).
- No test modification, deletion, weakening, or skipping.
- No commit, push, or history modification.
- No Wave 4 VEX change (separate owner reconfirmation when reached).
- No implementation of any wave.

## 8. Frozen post-capture sequence

1. Baseline capture (this request, when authorized).
2. **Independent review of the baseline evidence** (counts, failure identities + tracebacks, skip identities + reasons, reconciliation, REPRODUCE.md reproducibility).
3. **Formal baseline acceptance** by the owner.
4. Coding-authorization request → explicit owner authorization → implementation (Waves 1–4; Wave 4 separately reconfirmed).

**Requested decision: authorize execution of the 14-procedure baseline capture (+ F-1 reconciliation) as specified above.**
