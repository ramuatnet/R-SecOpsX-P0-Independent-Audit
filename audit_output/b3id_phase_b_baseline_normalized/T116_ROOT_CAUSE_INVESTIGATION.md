# T116 INTER-RUN FAILURE — ROOT-CAUSE INVESTIGATION

**Date:** 2026-11-19
**Authorization:** owner "OPTION 2 — READ-ONLY INVESTIGATION" of `tests/test_t116_resource_limits.py::test_gate_cli_probes_all_enforcement_paths`
**Subject:** the inter-run difference between normalized runs 2a (pass) and 2b (fail) that triggered the §4/§5 STOP
**Mode:** source inspection and existing-evidence analysis ONLY. T116 not executed; no pytest; no threshold/config changes; no source/test modifications; no env-forcing; no cache/contract/git/V11 changes. Baseline capture remains STOPPED.

---

## 0. Verdict summary

| Item | Result |
|---|---|
| **Root-cause classification** | **PROBABLE** — non-deterministic watchdog-injection miss in the gate's best-effort one-shot async-exception path (timing/environment-sensitive enforcement-detection variance), NOT a code regression, NOT advisory-related, NOT configuration-related |
| Did 10.1s cross a documented threshold? | **NO.** 10.1s is the probe's OWN designed hard-cap completion — the source comment names this exact signature: `# hard cap: unenforced -> CHILD-DONE rc0`. The violated threshold is the probe's **1.0s CPU budget**, which the watchdog failed to enforce |
| Historical instability evidence | t116 passed in every previously documented run (all historical full regressions, Phase A runs, live-cache run 2a, frozen run 2a); introduced at `47c3da5`/`889170a` and **unchanged since** |
| 2a vs 2b configuration | **equivalent** — identical interpreter/env/pin/CACHE_FILE/cwd; commands differ only in `--tb=short` (display) and the run tag |
| Exact micro-cause of the miss | **UNRESOLVED at read-only scope** (registration failure vs delayed delivery vs guard race — distinguishable only by executing the probe, which is not authorized) |

## 1. Exact subprocess execution path (objective 1)

```
pytest process
└─ test_gate_cli_probes_all_enforcement_paths        tests/test_t116_resource_limits.py:231-250
   └─ subprocess.run([sys.executable, "-m", "analysis.validation.resource_limits", "--json"],
                     cwd=REPO, capture_output=True, timeout=120)          :239-243
      └─ gate CLI main() → run_probes()              analysis/validation/resource_limits.py:170-218
         ├─ _run_child("cpu_probe",    _CPU_CHILD)     ← THE FAILING PROBE
         ├─ _run_child("memory_probe", _MEMORY_CHILD)
         ├─ _disabled_control()      (_DISABLED_CHILD)
         └─ _check_probe()           (_CHECK_CHILD)
            each child = python -c "<_REPO_SNIPPET + script>", timeout=CHILD_TIMEOUT_S (20s)
            each child arms core/resource_limits.py: rl.activate(...) under @rl.guard
```

Test assertions: `proc.returncode == 0` (:244) and `payload["ok"] is True`, `all(p["expected"] for p in probes)` (:246-250).

## 2. Exact timeout and threshold definitions (objective 2)

| Constant | Value | Source |
|---|---|---|
| Test subprocess timeout | 120 s | `test_t116_resource_limits.py:243` |
| Gate child timeout | `CHILD_TIMEOUT_S = 20` s | `analysis/validation/resource_limits.py:44` |
| **cpu_probe CPU budget** | **1.0 s** (`rl.activate(0, 1.0)`) | `_CPU_CHILD`, `resource_limits.py:52-67` |
| cpu_probe hard cap | **10 s** (`end = time.time() + 10`, comment: `# hard cap: unenforced -> CHILD-DONE rc0`) | same |
| memory_probe memory cap | 192 MB (`rl.activate(192, 0)`); unenforced growth = 768 MB over 24×50 ms sleeps (~1.2 s+) | `_MEMORY_CHILD`, :69-84 |
| disabled_probe burn | 1.0 s, must complete (control) | `_DISABLED_CHILD`, :86-99 |
| check_probe budget | `1e-9` (immediate cooperative breach) | `_CHECK_CHILD`, :101-119 |
| Watchdog sampling | `SAMPLE_INTERVAL_S = 0.5` s (overshoot "bounded by one interval plus one stage") | `core/resource_limits.py:59`, docstring |
| Guard exit code | `LIMIT_EXCEEDED_EXIT_CODE = 2` | `core/resource_limits.py:60` |

## 3. Exit-code and `"ok": false` semantics (objectives 3–4)

- **`rc = 2`** = `LIMIT_EXCEEDED_EXIT_CODE` — the `@rl.guard` decorator's documented breach contract: print `[ERROR] RESOURCE LIMIT EXCEEDED kind=… limit=… observed=…` and exit 2 (`core/resource_limits.py` docstring; pinned by `test_guard_prints_machine_readable_row_and_exits_2`, `test_t116:205-220`).
- For **limit probes**, `_run_child` computes `expected = (rc == 2)` (`analysis/validation/resource_limits.py:132-133`) — the child must be **killed by the guard**. `check_probe` requires `rc == 2 AND "RESOURCE LIMIT EXCEEDED" in detail AND kind=cpu … AND "NO-RAISE" not in detail` (:156-164).
- **`"ok": false`** ⇔ `not all(p["expected"] for p in probes)` (:200) ⇔ at least one probe's enforcement expectation was not met.

**Run 2b probe outcomes (from the assertion repr):**

| Probe | Observed | expected | Outcome |
|---|---|---|---|
| **cpu_probe** (identified by signature) | `"detail": "CHILD-DONE \| "`, `elapsed_s: 10.1` → rc 0 | **false** | **FAILED — burn completed unenforced** |
| memory_probe, disabled_probe | hidden in pytest's assertion-repr elision (`'name"...sed_s'`) | — | not visible in the log (limitation §6) |
| check_probe | `elapsed_s: 0.08, rc: 2` | **true** | PASSED (cooperative breach fired correctly) |

**Identification of the failing probe as cpu_probe (not inference from position):** the elapsed 10.1 s is arithmetically unique to `_CPU_CHILD`'s `time.time() + 10` hard cap; `memory_probe`'s unenforced completion is ~1.2 s+, `disabled_probe` ~1.0 s, `check_probe` 0.08 s (visible). The `"CHILD-DONE | "` detail matches the burner's completion print.

## 4. The failure mechanism (objective 6) — how cpu_probe fails without any defect being introduced

`core/resource_limits.py:_Watchdog` (in the probe child): a daemon thread samples `time.process_time()` every **0.5 s**; when observed CPU exceeds the **1.0 s** budget it stores `LAST_BREACH` and calls `_inject()` — then **`_evaluate()` returns True and the watchdog thread exits** (`run()`: `if self._evaluate(): return`). `_inject()` is, by its own comment, **"best-effort"**:

```python
n = f(ctypes.c_ulong(_main_tid), ctypes.py_object(ResourceLimitExceeded))
self.injected = bool(n)
except Exception:  # pragma: no cover - injection is best-effort
    # Cooperative check() still raises from LAST_BREACH.
    self.injected = False
```

- The enforcement is a single `PyThreadState_SetAsyncExc` attempt into the burning main thread. **There is no retry** — after one `_evaluate()`-True cycle the watchdog terminates whether or not `n == 1`.
- The module docstring discloses the delivery model: the exception "fires between bytecodes … **long-running C calls delay it**"; cooperative stage-boundary `check()` exists precisely because "**even if injection never lands** the next stage refuses to start".
- **On Windows there is NO kernel backstop** (docstring: "Windows Job Objects are NOT adopted … POSIX carries the kernel backstop"; `resource` module absent → `enforcement_for()` returns `"watchdog"` only). cpu_probe's enforcement therefore rests ENTIRELY on the one-shot best-effort injection.
- If the single injection fails to register (or is delayed past the burn), the child runs to its 10 s hard cap and prints `CHILD-DONE` with rc 0 — **exactly the observed signature**, which the source comment pre-names as the unenforced case.

The design is sound for its purpose (fail-closed via cooperative checks in the product's `main.py` scan path) and its authors explicitly modeled injection non-delivery. But the gate PROBE converts "injection landed" into a hard pass/fail — so a transient delivery miss surfaces as `expected: false` and gate rc 1.

## 5. Evidence for and against the timing/environment-variance hypothesis

**Supporting (beyond the 10.1 s observation):**

1. **Mechanism**: one-shot best-effort async-exception injection with no retry and no Windows kernel backstop (§4) — timing-sensitive by construction; the code itself anticipates non-delivery in two places.
2. **Non-determinism**: identical code/config passed in run 2a on the same machine ~20 minutes earlier, and in **every previously documented run** (§7); failed only in 2b. A deterministic defect is excluded by the 2a pass.
3. **Orthogonality to the normalized-mode deviation**: the gate is stdlib-only (its own AST-whitelist test, `test_t116:63-84`) and consumes no advisory data — frozen-pin mode cannot affect it. The deviation is causally excluded.
4. **Run-level environment delta**: 2b was globally 8.7 % slower (1,040 s vs 957 s) — evidence of machine-load/scheduling difference between runs; async injection "between bytecodes" is scheduling-sensitive.
5. **Program precedent**: this codebase's history documents "GIL-lottery" false negatives in async thread-injection interplay (S2 calibration review, 2026-11-16) — the same variance class.
6. **Probe design**: `check_probe` (cooperative path, 0.08 s) passed in the same failing run — the guard machinery itself was healthy; only the watchdog delivery missed.

**Contradicting / limiting:**

1. The exact reason the single injection missed (SetAsyncExc returned 0 vs delayed delivery vs a guard-race) is **not determinable without executing the probe** — not authorized (§5 of the mandate: STOP if execution is required).
2. pytest's assertion-repr elision hides the middle probe outcomes (memory/disabled) — whether only cpu_probe failed cannot be proven from the log alone (arithmetic in §3 makes a second failing probe unlikely but not excluded).
3. No per-thread tracing exists in the evidence to prove the watchdog fired and `n` was 0.

## 6. Historical test evidence (objective 7)

- **Introduced:** `47c3da5` ("t-9.16: memory + CPU limits … PyThreadState_SetAsyncExc injection … exit-2 guard") and `889170a` (ftasks P0 foundation) — **no changes to `tests/test_t116_resource_limits.py`, `core/resource_limits.py`, or `analysis/validation/resource_limits.py` since introduction** (git log, read-only).
- **Recorded runs passing t116:** all historical full regressions (5,032→5,207 populations), Phase A runs (5,221/4/74 and 5,222/3/74 — failure identities never included t116), live-cache baseline run 2a (5,220/5/74 — not among the 5), frozen run 2a (5,222/3/74). **First and only failure: frozen run 2b.**
- No prior flake record for `resource_limits` exists in `audit_output/` (grep). The test docstring itself budgets "~10s" — it is a known-long, subprocess-heavy test (four child spawns).

## 7. Run 2a vs run 2b execution-condition comparison (objective 8)

| Dimension | Run 2a | Run 2b | Equivalent? |
|---|---|---|---|
| Command | `pytest -q -rf -p b3id_pin_plugin` | `pytest -q --tb=short -rf -p b3id_pin_plugin` | ✅ identical except display flag (`--tb=short`) + `B3ID_RUN_TAG` |
| Interpreter / cwd | same `python`, repo root | same | ✅ |
| Env | `RSECOPSX_LIVE_FEEDS=0`, `PYTHONPATH=TEMP` | identical | ✅ (activation proofs) |
| Advisory state | pin `9d7aa226…` via `CACHE_FILE` | identical (proof hash matches) | ✅ |
| Concurrent heavy jobs | none (serialization held) | none | ✅ |
| Total duration | 957.24 s | 1,040.42 s | ❌ 2b +8.7 % (environment variance) |
| Outcome | 3 documented failures | 3 documented + t116 | the investigated delta |

## 8. Root-cause classification

**PROBABLE — timing/environment-sensitive watchdog-injection variance (enforcement-detection miss), not a defect introduced by any Phase B activity.**

- Mechanism + failure signature established in source (§3–§4).
- Deterministic code defects: **excluded** (2a pass on identical code; files unchanged since introduction).
- Advisory/frozen-mode causes: **excluded** (stdlib-only gate, identical pin state both runs).
- Configuration causes: **excluded** (§7).
- The precise micro-cause of the single injection's non-delivery remains **UNRESOLVED** at read-only scope (would require executing the probe).

Not CONFIRMED (no reproduction/trace of the missed injection), not UNRESOLVED (mechanism, signature, and exclusions established), not OTHER.

## 9. Recommendation for baseline disposition

**Recommended: classify `test_t116_resource_limits.py::test_gate_cli_probes_all_enforcement_paths` as a documented environmental-variance identity of the same standing as the R-FR3-2 timing class** — disclosed with this mechanism evidence, not absorbed silently — then:

1. Accept **run 2a as the frozen-mode run of record** for the summary artifact (it holds the documented baseline identity set exactly: 3 documented failures, 5,222 passed).
2. **Resume the capture**: run 3 (skip identities) + instrument procedures 5–11 + F-1 RECONCILIATION.md (with the t116 inter-run variance disclosed and classified per this report) + after-state verification.
3. Optionally (needs separate authorization): repeat the **single t116 test** alone under idle conditions to empirically corroborate the variance classification (seconds of runtime, no suite involvement).
4. Keep the t116 variance recorded in the baseline evidence as a named flake identity with this report as its classification record — consistent with the F-1 reconciliation mandate ("compare … failure node identities … any environmental or timing differences").

**Not recommended:** silently absorbing the 2b failure into the baseline identity set (the mandate forbids it without explicit owner approval), or treating it as a code regression (evidence excludes it).

## 10. Compliance statement

Read-only honored: T116 not executed; no pytest; no rerun of 2a/2b/3; no threshold/config/env-forcing; no source/test/script modification; no cache/contract/git/V11 changes; original live-cache anomaly evidence, both frozen-run logs, both pin activation proofs, and the pin (sha256 `9d7aa226…`) preserved. Outputs: this report only.
