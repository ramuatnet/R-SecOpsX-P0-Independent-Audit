# B3-ID Phase B — Wave 1 Corrective Closure Report

**Task:** Wave 1 corrective closure and re-gate preparation (F-W1-1 correction + focused test, F-W1-2 read-only RCA, F-W1-3 decision record, G-W1-1 evidence gap closure).
**Date:** 2026-11-19
**Repository:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` — branch `feature/r2-multiecosystem-graph`, HEAD `0da0d80`
**Boundary honored:** no Wave 2/3/4 implementation; no full regression launched; no contract/authorization/pin/protected-file modification; no staging/commit/push; standing artifacts untouched. **Wave 1 is NOT declared accepted** — the gate decision remains with the owner.

> Evidence-label legend: **[V]** independently verified · **[A]** agent-reported · **[I]** evidence-based interpretation · **[U]** unresolved.

---

## 1. Initial repository state **[V]**

Captured before any change: HEAD `0da0d80` on `feature/r2-multiecosystem-graph`; staged empty; 8 tracked modifications (2 protected + 6 authorized Wave-1 files); `tests/test_finding_identity_phase_b.py` untracked; `stash@{0}` intact; `tests/test_sarif_codeflows.py` still carrying F-W1-1 unrepaired (verified before correction). State matched expectations — no stop condition triggered.

## 2. Authorization and contract verification **[V]**

| Anchor | sha256 | Status |
|---|---|---|
| Contract `audit_output/B3_ID_PHASE_B_IMPLEMENTATION_CONTRACT.md` | `8feae8737f28a3d1f9ebe6bb784a9db8bbced84ff0593d36949161d78a905239` (92,556 B) | exact — unmodified |
| Coding authorization record | `74f805181a917449e3f5df0a11cc8f98f9eece9d01add0e777a30f3cbfc5fd9a` (18,939 B) | exact — unmodified (full hash read from the file) |
| Frozen pin `tests/replay/vuln_cache_pinned.json` | `9d7aa22614ce1162ba402841e9d7d0f834dbfcf9cdbd72291991172c51682759` (122,555 B) | exact — unmodified |

## 3. F-W1-1 — root cause, correction, focused test evidence **[V]**

**Root cause (restated):** the initial Wave-1 edit re-emitted the tail of `test_codeflow_structure_is_sarif_2_1_0_shaped` with 8/12-space indentation where the original (`0da0d80`) uses 12/16 — demoting `for tfl in tf["locations"]:` out of `for tf in flow["threadFlows"]:` into a sibling loop that iterates the leaked `tf` (last threadFlow only).

**Correction applied (authorized by this task):**
1. The 7-line block was restored **byte-identically to its `0da0d80` form** (nested 12/16). Verified at diff level: the file's diff vs `0da0d80` is now **+73/−0 — pure addition** with **zero changes inside the legacy test region** (hunk `@@ -87,3 +89,74 @@` is additive-only).
2. The banner was corrected to a truthful correction note (it now discloses the F-W1-1 event and the restoration instead of the former false "byte-unchanged" claim).
3. A focused regression test was added: `test_multi_threadflow_codeflow_fully_validated` — patches the code-flow producer with a **two-threadFlow fixture carrying distinguishable locations** (`flow1-step` with an INVALID physicalLocation: empty uri + zero line; `flow2-step` valid) and requires the legacy structural test to REJECT it. Under any future re-demotion, the first threadFlow's defect escapes and the test fails (`DID NOT RAISE`).
4. No other legacy assertion was touched; no refactoring; no fixture change; no staging/commit.

**Red/green demonstration (actual pytest exit codes captured directly, F-W1-6 corrected):**

| Step | Tree state | Result | Exit code | Evidence |
|---|---|---|---|---|
| RED | defect present + focused test added | `1 failed, 8 passed` — `FAILED …test_multi_threadflow_codeflow_fully_validated` with `Failed: DID NOT RAISE <class 'AssertionError'>` | **PYTEST_RC=1** | `wave1corr_fw11_red.log` (`57cde4eb…`, 2,507 B) |
| GREEN | defect corrected (nesting restored) | `9 passed` | **PYTEST_RC=0** | `wave1corr_fw11_green.log` (`5c60498e…`, 112 B) |

The focused test **fails against the defective implementation and passes against the corrected implementation** — the literal §3.5 demonstration, with the defective variant's behavior (flow-1 defect silently missed) captured in the retained RED log.

## 4. F-W1-2 — investigation and conclusion **[V/I/U]**

Read-only root-cause investigation of `tests/test_single_walk.py::test_walk_10k_file_tree_is_fast` (observed 4.52s vs 3.0s budget in the Wave-1 full regression):

**Verified facts:**
- **Zero causal coupling to Wave-1:** `core/file_index.py` (the walked code) contains no import or call of any Wave-1 module — `sarif.json` / `security_findings_webhook.json` appear only as excluded-artifact *filename constants*; the Wave-1 diff (SARIF/webhook/audit-gate surfaces + tests) touches nothing on the walk path. The test file itself is untouched since `c45e2b1` (`t-0.2: one walk, one skip policy, one shared content cache`) — pre-Wave-1. Wave-1 causation is **ruled out**. [V]
- **Test shape:** 10,000 files across 100 freshly created directories in pytest tmp (C: drive), single `file_index.walk` timed with `perf_counter`, wall-clock budget 3.0s; its own docstring declares it a wall-clock regression guard. [V]
- **Host-contention proxy:** the same process ran the whole suite in 1:39:30 vs 15:57 (run 2a) / 17:20 (2b) / 17:44 (3) / 30:56 (Phase A run) — 3.2×–6.2× inflation; the walk test was the **only** timing failure in the run (the load-adaptive redos envelope and T116 passed). [V]
- **No historical per-test timings exist** (baseline captures used `-q` without `--durations`) — a direct then-vs-now comparison is impossible. [U]
- Disk-full ruled out as of this task (15.1 GB free on the tmp drive); the state *during* the run is unknowable retroactively. [I]

**Conclusion:** the cause is **not established — UNRESOLVED (class 5)**. The most defensible hypothesis is transient host contention during the run (including real-time AV scanning of 10,000 freshly created files), supported by the suite-wide slowdown and the zero-coupling proof, but not proven. **No threshold change, no test change, no "environmental" classification.** Recommended disposition (owner decision): authorize a single-test repeat (`pytest tests/test_single_walk.py::test_walk_10k_file_tree_is_fast -q` with direct exit-code capture and a timing print) — a sub-3s result supports transient contention; a persistent >3s would require deeper investigation. T116-precedent handling.

## 5. F-W1-3 — decision record (B8 UID absence policy) — **PENDING OWNER APPROVAL**

**Interpretation A — tolerant (current implementation):** a finding's uid is format-checked **only when present** (`^b3id1-[0-9a-f]{32}$`; malformed flagged, never repaired); duplicates flagged (R-7); SARIF↔payload drift flagged both ways; **absent uid = fall-through, not a violation**.
- Compatibility: all 17 standing artifacts (513 findings, 0 uids) remain B8-clean; no audit storm on legacy outputs.
- Security/auditability: malformed, duplicate, and drift classes remain fail-closed; **residual risk**: a wholly uid-less NEW artifact passes format/dupe checks vacuously (drift binds only when one side carries keys).
- Affected artifact classes: pre-Phase-A outputs (the 17 standing artifacts), plus hypothetically any post-migration artifact whose uid assignment silently broke.

**Interpretation B — strict:** every finding must carry a well-formed uid; absence flagged.
- Compatibility: all 17 standing artifacts would flag (513 findings) — the contract's own acceptance item "B8 clean on standing `data/outputs` artifacts" becomes **unsatisfiable** without regenerating every standing artifact.
- Security/auditability: strongest (a uid-less new artifact cannot slip), but it relocates the real control (pipeline uid survival) into the audit gate and conflates "legacy artifact" with "broken new artifact".

**Recommendation: Interpretation A**, with the residual risk closed at the pipeline level (sole-generator uid assignment at `core/analyzer.py:1192`; Wave-2 G13/N1–N2 tests will pin uid survival at all four normalize sites) and an optional future enhancement — a payload stage marker letting B8 require uids only on artifacts declared post-migration — under separate authorization if desired.

**Contract clarification required (owner-approved amendment; NOT made here):** Tier-1 #6's "uid format `^b3id1-[0-9a-f]{32}$` on every finding" should read "uid format checked on every uid a finding **carries**; absent uid = fall-through per §3.4 (not a B8 violation); malformed flagged" — reconciling it with §3.4/§3.6 and the standing-artifact acceptance item.

## 6. G-W1-1 — standing-corpus comparison **[V] — CLOSED**

Reproduced the baseline procedures on the corrected tree with the baseline's own parameters (target `tests/vuln-test-corpus/sast`, workers=4, per `09_sarif_snapshot.json` self-description):

- **G3 (SARIF identity vs `09_sarif_snapshot.json`):** 23/23 results; scan_rows 34==34; **every legacy `primaryLocationLineHash` value byte-identical, ordered-equal and multiset-equal** to the accepted baseline; the additive `rsecopsxFindingUid/v1` key present on all 23 results and **equal to the payload `finding_uid` everywhere**. Evidence: `wave1corr_gw11_g3_sarif_compare.json` (row-by-row table included).
- **G1 (repeat-scan identity vs `05_repeat_scan.json` shape):** two scans → uid sequences **identical** (23/23); counts match the baseline artifact's recorded shape (23/23, `identical: true`). Note [I]: the baseline artifact stored counts+flag only (no uid list), so the identity bridge to the baseline runs through the 23 fingerprint rows above; the full uid list is now recorded for future comparisons. Evidence: `wave1corr_gw11_g1_repeat_scan.json`.
- **Standing-artifact uid sweep:** 17 `data/outputs/*/clean_report.json` artifacts, **513 findings, 0 carrying `finding_uid`**; SARIF artifacts checked: **0 uid keys** — every standing artifact is the pre-Phase-A legacy class, exactly as disclosed in the gate report. Existing fields and values remain unchanged (the sweep is read-only; no standing artifact was modified). Evidence: `wave1corr_gw11_standing_uid_sweep.json`.
- Compatibility exceptions/gaps: none new — the standing artifacts are legacy-class by construction; the Wave-1 emission surfaces are additive and the legacy SARIF identity values are proven byte-identical on the live corpus (G3).

## 7. Exact commands executed and actual exit codes **[V]**

| # | Command | Exit code | Purpose |
|---|---|---|---|
| 1 | `python -m pytest tests/test_sarif_codeflows.py -q` (RED: defect present + focused test) | **1** (captured as `PYTEST_RC=1` in the log) | demonstrate fails-against-defective |
| 2 | `python -m pytest tests/test_sarif_codeflows.py -q` (GREEN: corrected) | **0** (`PYTEST_RC=0`) | demonstrate passes-against-corrected |
| 3 | `python "$TEMP/wave1corr_gw11_compare.py"` | 0 | G-W1-1 evidence generation |

Exit-code handling per the task's rule: pytest exit codes captured **directly** (`rc=$?` immediately after pytest, appended to the log) — no compound-status ambiguity. Git/python inspection commands were read-only.

**Proposed re-gate command (NOT executed — requires explicit owner approval):** `RSECOPSX_LIVE_FEEDS=0 PYTHONPATH="%TEMP%" python -m pytest -q -rf -rs -p b3id_pin_plugin` with `PYTEST_RC=$?` captured immediately after pytest.

## 8. Files changed and diff summary **[V]**

| File | Change |
|---|---|
| `tests/test_sarif_codeflows.py` | **only in-repo change this task**: vs `0da0d80` now **+73/−0 (pure addition)** — `import pytest` (2 lines), truthful correction banner (9 lines), 3 additive uid tests, 1 focused multi-threadFlow regression test. The legacy structural test region: **zero diff lines — byte-identical to Phase A**. |
| Evidence files (add-only, `audit_output/b3id_phase_b_baseline/`) | `wave1corr_fw11_red.log`, `wave1corr_fw11_green.log`, `wave1corr_gw11_g3_sarif_compare.json`, `wave1corr_gw11_g1_repeat_scan.json`, `wave1corr_gw11_standing_uid_sweep.json` |
| Script (outside repo) | `%TEMP%\wave1corr_gw11_compare.py` |

All other tracked mods unchanged; no staging; no commit; HEAD `0da0d80`.

## 9. SHA-256 evidence manifest **[V]**

| Artifact | sha256 | Size |
|---|---|---|
| `wave1corr_fw11_red.log` | `57cde4ebdb6939e1472ed553b0f806bde5401a38cda93e6585b4448d6c456b2c` | 2,507 B |
| `wave1corr_fw11_green.log` | `5c60498e8994c82efd9ac45a75843f87a6b47d4b7f962c1dab6472ae2330ef54` | 112 B |
| `wave1corr_gw11_g3_sarif_compare.json` | `1cab4b7dd766b977a077c2fcf3ef5d365e67194145e3f37ce48c727d09e3ff49` | 7,581 B |
| `wave1corr_gw11_g1_repeat_scan.json` | `3f61fa4068eccc85b380315b9f88750d04f44e60aa8bed77cc8dcfc8b839dab8` | 5,920 B |
| `wave1corr_gw11_standing_uid_sweep.json` | `8f1adbb38551e60f91bcd1461b1dba03dc140db639f042e2064400a3102f1d55` | 3,151 B |
| Contract / authorization / pin | `8feae873…` / `74f80518…cbfc5fd9a` / `9d7aa226…` | unchanged (§2) |
| Prior gate report + superseded copy | `c1f6f8ee…` / `05d7b5c8…` | unchanged (preserved) |

## 10. Remaining limitations and owner decisions required

1. **Re-gate regression (approval required):** the corrected tree differs from the tree the Wave-1 full regression ran on (one test file changed). A fresh full-suite frozen-pin run is **recommended before any acceptance decision** — not launched (this task's boundary). The change is test-only, so risk is low, but the re-gate standard requires current-tree evidence.
2. **F-W1-2 disposition (decision required):** unresolved per the rules; optional single-test repeat offered (T116 precedent).
3. **F-W1-3 ruling (decision required):** adopt Interpretation A (tolerant; recommended) or B (strict + regenerate standing artifacts); if A, approve the contract clarification wording in §5.
4. **G-W1-1 residual note [I]:** the baseline procedure-5 artifact stored counts+flag only; the uid-level bridge to the accepted baseline is established via the byte-identical 23-row SARIF fingerprint comparison, not a stored uid list.
5. Wave 2/3/4: **not started; remain on hold** pending the owner's fresh gate review.

---

*This report prepares re-gate evidence; it does not declare Wave 1 accepted. The gate verdict remains an owner decision after review of this closure evidence.*
