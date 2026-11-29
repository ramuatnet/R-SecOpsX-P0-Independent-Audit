# NORMALIZED BASELINE — STOP REPORT: inter-run difference (owner §4/§5)

**Date:** 2026-11-19
**Trigger:** owner authorization §4 — "Any unexplained difference between the two runs is a STOP condition"; §5 — "New unexplained failure identities appear" → stop immediately. "Do not silently repair, suppress, normalize or rerun around a failure."
**Status:** **CAPTURE STOPPED after run 2b.** Run 3 (skip identities), instrument procedures 5–11, and F-1 RECONCILIATION.md were NOT executed. No rerun performed.

---

## 1. What was executed before the STOP

| Item | Artifact | Result |
|---|---|---|
| Pin verification (§1) | `PIN_MECHANISM.md` §4 | pin exists; 122,555 B; sha256 `9d7aa226…`; git-tracked; byte-identical to HEAD |
| Mechanism establishment (§1) | `PIN_MECHANISM.md` §1–3 | existing reviewed mechanism `replay._pin_advisory_state` (env air-gap + CACHE_FILE repoint + memo clear); process-scope TEMP plugin delegates to it verbatim; write-safety proven (offline early-return before sole `_save_cache`) |
| Before-state | `01_tool_versions.txt`, `14_environment.txt`, `12_git_state_START.txt`, `04_integrity_PRE.txt` | complete |
| **Run 2a (summary, frozen)** | `02_failure_summary.log`, `pin_activation_proof_2a.json` | **3 failed, 5,222 passed, 74 skipped (957.24s)** — failures = the 3 documented baseline identities; **both anomalous SCA tests PASSED**; no new identities |
| **Run 2b (tracebacks, frozen)** | `02_failures_short_tb.log`, `pin_activation_proof_2b.json` | **4 failed, 5,221 passed, 74 skipped (1,040.42s)** — the 3 documented identities + **1 NEW identity** |
| Run 3, instruments 5–11, RECONCILIATION | — | NOT RUN (stopped) |

Both runs consumed the identical immutable advisory state (activation proofs: same pin sha256 `9d7aa226…`, same effective CACHE_FILE, `RSECOPSX_LIVE_FEEDS=0`) — the inter-run difference is **not** advisory-data related.

## 2. The inter-run difference (evidence)

| | Run 2a | Run 2b |
|---|---|---|
| Counts | 3 failed / 5,222 passed / 74 skipped | 4 failed / 5,221 passed / 74 skipped |
| Duration | 957.24s | 1,040.42s (+8.7%) |
| Failure identity set | 3 documented | 3 documented + `tests/test_t116_resource_limits.py::test_gate_cli_probes_all_enforcement_paths` |

**New identity traceback (from `02_failures_short_tb.log`):**
```
tests\test_t116_resource_limits.py:244: in test_gate_cli_probes_all_enforcement_paths
    assert proc.returncode == 0, (proc.stdout[-2000:], proc.stderr[-2000:])
E   AssertionError: ('{"elapsed_s": 11.9, "ok": false, "probes": [{"detail": "CHILD-DONE | ",
   "elapsed_s": 10.1, "expected": false, "name"... "elapsed_s": 0.08, "expected": true,
   "name": "check_probe", "rc": 2}], "schema": "rsecopsx.resource_limits_gate/v1"}', '')
E   assert 1 == 0
```
The test spawns a subprocess (`python -m analysis.val…` resource-limits gate CLI) whose self-report shows `"ok": false` with a child probe at **10.1s elapsed** and `check_probe` rc=2 — a **timing/resource-sensitive probe** consistent in shape with the known environmental timing-flake class (cf. R-FR3-2), but it is a **new identity with no prior classification** and therefore remains **unexplained** under the mandate.

Candidate (NOT assigned as cause): subprocess timing sensitivity under the 8.7% slower run (1,040s vs 957s) / machine-state variance. Ruled out as cause: advisory-data state (identical pin both runs, proven). Not investigated further: repair/rerun prohibited.

## 3. Integrity at STOP (owner §5 checks)

| Check | Result |
|---|---|
| Pin modified / hash changes | **NO** — `9d7aa226…` unchanged before and after both runs (byte-for-byte) |
| Test accessed live OSV/GHSA | **NO** — transport-layer air-gap (`RSECOPSX_LIVE_FEEDS=0` in both activation proofs; `_post_json`/`_get_json` raise `AdvisoryServiceDisabled`) |
| Fallback to `data/.vuln_cache.json` | **NO** — live cache hash unchanged (`ad35c9ce…`); effective CACHE_FILE = pin in both proofs |
| Two runs used different advisory states | **NO** — identical pin hash / cache file / env in both proofs |
| New unexplained failure identities | **YES → the STOP trigger** |
| Approved contract hash changed | **NO** — `8feae873…` unchanged |
| Protected files / repo state changed unexpectedly | **NO** — tracked mods = the same 4; stash intact; overnight report `7b7f3738…` unchanged |
| Source/test/fixture/label/script modification needed | NO modification made or needed |

## 4. Disposition (owner decision required — none taken)

1. **Classify + continue:** accept `test_t116_resource_limits.py::test_gate_cli_probes_all_enforcement_paths` as a timing/environment flake of the documented class (evidence: subprocess elapsed 10.1s boundary, run-duration correlation), and authorize resuming run 3 + instruments + F-1 reconciliation with this disclosed inter-run variance.
2. **Probe first:** authorize a read-only look at the t116 gate probe's timing thresholds (source inspection only) before deciding.
3. **Treat 2a as the run of record** and complete the remaining artifacts from it (run 3 still required for skip identities).

Original anomalous live-cache evidence (`../b3id_phase_b_baseline/`) remains untouched.
