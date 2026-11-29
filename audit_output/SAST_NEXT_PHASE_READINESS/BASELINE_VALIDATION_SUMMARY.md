# BASELINE_VALIDATION_SUMMARY.md — SAST Next-Phase Readiness (Current Baseline)

**Repo:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` · **Branch:** `feature/r2-multiecosystem-graph` · **HEAD:** `993f6b8255187775b195ef348ff6c994a1ed9737`
**Date:** 2026-11-18 · **Mode:** READ-ONLY (no implementation, no staging, no commit, no remote)
**Evidence classes:** DIRECTLY_VERIFIED / HISTORICAL / INFERENCE / RECOMMENDATION / UNVERIFIED

---

## 1. Repository identity (DIRECTLY_VERIFIED)

| Field | Value | Expected | Status |
|---|---|---|---|
| Root | `D:/Data/Code test/R-SecOpsX_P0_AUDIT` | — | ✅ |
| Branch | `feature/r2-multiecosystem-graph` | same | ✅ |
| HEAD | `993f6b8255187775b195ef348ff6c994a1ed9737` | `993f6b8…` | ✅ |
| Latest commit subject | `test(sast): add portable synthetic prod-tree fixtures` | same | ✅ |
| Commit count | 310 | — | ✅ |

No discrepancies. (The Option B synthetic-fixture commit `993f6b8` is the HEAD — the completed governance work this review builds on.)

---

## 2. Working-tree state (DIRECTLY_VERIFIED)

| Item | State |
|---|---|
| Tracked modifications | **2** — `data/.vuln_cache.json` (M) and `audit_output/SAST_OVERNIGHT_EXECUTION_REPORT.md` (M). Both are **pre-existing/excluded**, preserved exactly as found. |
| Untracked entries | 155 (pre-existing evidence + docs; all preserved, not touched) |
| Staged changes | none |
| Stash | `stash@{0}: WIP on fix/dependency-quarantine-edge-join: d39b2aa …` (intact) |

**Committed vs uncommitted distinction:** HEAD `993f6b8` is committed and clean for the 16 Option B files. The 2 tracked modifications + 155 untracked entries are **uncommitted working-tree state**, untouched by this review.

---

## 3. SAST test & fixture structure (DIRECTLY_VERIFIED)

- **275 test files** under `tests/`.
- Key SAST surfaces present: rule-format (`test_rule_format_v1`), SARIF codeFlows (`test_sarif_codeflows`), taint interproc (`test_taint_interproc`, `test_v11_taint_intermediate_variable_flows`), telemetry (`test_t1403_scan_telemetry`), vuln-cache durability/TTL (`test_vuln_cache_*`), OWASP/AIBOM (`test_v11_p0_owasp_aibom_conformance`), phase-B rules (`test_v11_phase_b_rules`), data-flow UUID stability (`test_t115_data_flow_uuid_stability`).
- Source modules: `scanner/` 83 py, `analysis/` 201 py, `reporting/` 16 py, `core/` 43 py.
- Registered-marker policy in `conftest.py` (cltask rule 2); `requires_rust_ext` registered (3 references); Rust-conditional skips in place.

---

## 4. SAST inventory & roadmap (HISTORICAL + cross-checked)

Authoritative sources read:
- `audit_output/SAST_ROADMAP.md` — **checkpoint at `6a07066` (2026-11-17), STALE relative to HEAD `993f6b8`.** Its P0/P1 items (collection, markers, Rust skips, dead-code, self-sbom, B8, B6/E7, C1 PHP YAML, E1 codeFlows, B5) are now **committed** (visible in recent log: `3ff8c20`, `6bec6ed`, `a8a9b52`, `9293b1b`, `5476f3b`, `12a17d8`, `6e18771`, `bc830c7`, `fe33c6b`). So the roadmap understates completion.
- `audit_output/SAST_GAP_MATRIX.csv` — **current to HEAD** (46 rows, references the P0/P1 commits as IMPLEMENTED_VERIFIED). This is the more reliable status source. Classes: IMPLEMENTED_VERIFIED / PARTIAL / MISSING / OUT_OF_SCOPE / DEFERRED.
- `audit_output/SAST_FEATURE_INVENTORY.md`, `audit_output/OVERNIGHT_PENDING_WORK_INVENTORY.md` — supporting inventories.

**Cross-check:** the candidate-area statuses in `SAST_REMAINING_GAP_MATRIX.csv` (this deliverable) were verified against source code (not copied from the roadmap). Where the roadmap and gap-matrix disagree, source-code inspection was used as the tiebreaker (e.g. C2 verified MISSING in code despite roadmap listing it as a P2 slice).

---

## 5. SAST validation reports & evidence (HISTORICAL — not re-run)

Present under `audit_output/` (preserved, not modified): overnight execution reports, R2/R2.x delivery + review reports, F-R3/F-RG remediation + review, B1 hygiene, CycloneDX offline-schema series, acceptance-closure, Option B fixture/commit-review/post-commit-closure. These establish the historical regression baseline and the previously disclosed limitations.

---

## 6. Known failures, skips, limitations, unresolved items (HISTORICAL + DIRECTLY_VERIFIED)

| Item | Status | Class |
|---|---|---|
| **t118 self-SBOM CRLF/LF drift** | Pre-existing limitation (autocrlf fresh-clone); baseline-reproduced; adjacent regression **54 passed / 1 failed (t118) / 1 skipped** — NOT fully green | HISTORICAL (F-CR-2) |
| **Rust-conditional skips** (span-layer + fuzz) | Parked (native core not built); `requires_rust_ext` markers present | DIRECTLY_VERIFIED |
| **F-CR-1** annotation-correction process deviation | Disclosed (marker logic unchanged) | HISTORICAL |
| **F-CR-3** M10 inline `skipif` precedence | Disclosed | HISTORICAL |
| **SARIF official schema not vendored** | E1 codeFlows present but schema validation is structural only (disclosed) | DIRECTLY_VERIFIED |
| **SCA/advisory corpus drift** (G0-A2-005) | OUT_OF_SCOPE (SCA workstream) | HISTORICAL |
| **D3 property-prop / D5 path-sensitivity behavior** | UNVERIFIED (probe-first required before any claim) | UNVERIFIED |

---

## 7. Current SAST maturity assessment (INFERENCE from verified evidence)

The SAST core is **mature on the languages it covers** (Python/JS/TS/Java/Go/PHP/Ruby/C#/Solidity + long-tail) with a declarative YAML rule engine, interprocedural taint (Python), scoring, verdict arbitration, SARIF codeFlows, suppression handling, and a fail-closed report-audit gate — most P0/P1 foundational work is committed and verified. The **clearest remaining capability gap is language coverage of Windows scripts** (PowerShell/Batch/VBScript are entirely unscanned). Secondary gaps are correctness/robustness (incremental-cache FN risk, stable-ID completeness, diff-scan safety, suppression staleness) and reporting richness (telemetry percentiles, ATT&CK/CAPEC per-rule mapping, rule lifecycle governance).

---

## 8. Preservation verification (DIRECTLY_VERIFIED)

- No source/test/fixture/config/checksum file modified.
- No staging, no commit, no remote operation.
- `data/.vuln_cache.json` and `audit_output/SAST_OVERNIGHT_EXECUTION_REPORT.md` preserved exactly (still M/unstaged).
- All untracked evidence + `audit_output/` dirs preserved (new dir `SAST_NEXT_PHASE_READINESS/` added — additive only).
- `R-SecOpsX_V11` not accessed; protected root `reports/`, `quarantine/`, `backup/` contents not read.

---

## 9. Unavailable / unverified evidence (disclosed)

- Full test suite **not executed** in this review (read-only planning). Test counts/skip markers inspected; regression results cited are historical.
- D3/D5 taint behavior **not probed** (UNVERIFIED).
- Gap-matrix rows outside the candidate areas read but not each independently re-verified against code.
