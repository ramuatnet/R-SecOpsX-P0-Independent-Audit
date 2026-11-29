# F-R3 Independent Review Package — manifest

Branch under review: `fix/fr3-thread-cpu-budget` @ `3563a0eae4e50857e7e0cf547382bd4f97186d0f` (parent = integrated baseline `3d1ec9c`).
Report: `audit_output/FR3_IMPLEMENTATION_REPORT.md`. All paths relative to the
P0_AUDIT worktree root.

## Source diff (exactly two authorized files)

```
git diff 3d1ec9c..3563a0e -- core/regex_budget.py tests/test_redos_budget.py
```
- `core/regex_budget.py`: six measurement lines process_time → thread_time +
  three docstring disclosures (+28/−9).
- `tests/test_redos_budget.py`: 12-scenario additive matrix (+401; 2 import lines).
- No other tracked file touched by the commit (pre-existing dirty
  `data/.vuln_cache.json` excluded; untracked `audit_output/` is evidence).

## Evidence inventory (`audit_output/fr3/`)

| Artifact | What it proves |
|---|---|
| `logs/phase1_calibration.py/.txt` | design-time probe: single-rule windows do not contaminate reliably; multi-rule windows do; 15.625 ms tick |
| `logs/phase1b_calibration.py/.txt` | decisive pre-fix profiles: 8-spinner 5 MB worst row 1343.8 ms (8 rows over budget); 1-spinner 1.87×; 1 MB 7 band violations; thread_time micro-benchmarks |
| `logs/red_run_matrix.txt` | pre-fix red-first run: 4 red (S2/S3/S5/S7) / 8 green — matches the proposal's expectations |
| `logs/green_run_redos_module2.txt` | post-fix redos module 25/25 (13 existing + 12 new) |
| `logs/green_run_gradle.txt` | gradle suite 35/35 |
| `logs/green_run_redos_module.txt` | first green run (24/25) — S4 v1 flake, superseded by v2 (disclosed) |
| `logs/fr3_targeted_gates.py/.txt` | reproducible gate driver: oracle 2-direction, W1 43/43, npm byte-stability `67e638d8`, downstream zero leak |
| `logs/fr3_oracle_reject.txt` / `fr3_oracle_accept.txt` | two-direction proof (exit 1 / exit 0) |
| `logs/fr3_w1_check.txt` | W1 43/43 fresh scan |
| `logs/fr3_full_regression.log` | 27 / 5,044 / 67 in 24:06 (single run, no reruns) |
| `logs/fr3_failure_ids_norm.txt` | 27 failure identities — byte-identical to `audit_output/h1_ff/logs/ff_failure_ids_norm.txt` (f62c7e25) |
| `results/probe_scan/`, `results/w1_rescan/`, `results/npm_run1/`, `results/npm_run2/` | scan payloads backing the targeted gates |

## Reviewer reproduction steps

1. **Diff review:** `git show 3563a0e --stat` → exactly 2 files.
2. **Red-first verification:** at `3d1ec9c` with the matrix file materialized
   (`git show 3563a0e:tests/test_redos_budget.py` into a pre-fix worktree),
   `python -m pytest tests/test_redos_budget.py -k fr3 -q` → 4 failed / 8 passed.
3. **Green verification:** at `3563a0e`, `python -m pytest tests/test_redos_budget.py -q`
   → 25 passed; `python -m pytest tests/test_lock_graph_gradle.py -q` → 35 passed.
4. **Targeted gates:** `python audit_output/fr3/logs/fr3_targeted_gates.py` → ALL GREEN
   (writes under `audit_output/fr3/`; ~2 min; needs network-free runtime only).
5. **Identity diff:** sha256 of `logs/fr3_failure_ids_norm.txt` head =
   `f62c7e25`; `fc /b` (or `git diff --no-index`) vs `audit_output/h1_ff/logs/
   ff_failure_ids_norm.txt` → byte-identical.
6. **Structural pin:** `grep -c "time.thread_time()" core/regex_budget.py` → 6;
   `grep -c "time.process_time()" core/regex_budget.py` → 0.

## Known deviations from the proposal (all disclosed in the report §3/§6)

- S9 asserts the calibrated 15.625 ms GetThreadTimes tick (the proposal's
  "sub-millisecond resolution" claim did not reproduce on 3.14.3/win32).
- S2/S3/S5 use the multi-rule acceptance-shape window (evidence-calibrated).
- S7 upgraded to a red-capable structural pin.
- S4 rewritten v1→v2 during implementation (deterministic probe; flake disclosed).
