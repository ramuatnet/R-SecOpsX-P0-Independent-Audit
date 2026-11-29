# frg1/REVIEW_PACKAGE.md — independent review entry point

**Subject:** F-RG-1 (Gradle conflict+elision) implementation commit
`20542e319e4c102163ecb04cc30ca258cf33bc82` on `fix/rg1-gradle-conflict-elision`
(parent `3fbc317dfbef917ca7205059f81bbbe33936a744` = current
`feature/r2-multiecosystem-graph` HEAD; NOT integrated).

**Read in order:**
1. `audit_output/F_RG_1_IMPLEMENTATION_REPORT.md` — the delivery report (scope, semantics, red-first, gates, disclosures).
2. `audit_output/F_RG_1_REMEDIATION_PROPOSAL.md` — the approved proposal (source of truth; §2 semantics, §3 matrix, §4 change bounds/gates).
3. `audit_output/F_RG_1_OVERNIGHT_READINESS_REPORT.md` — the readiness package the authorization was granted against (fixture locations, matrix design, branch-name discrepancy disclosure).

**Diff review:**
- `git show --stat 20542e3` — exactly 3 files (+447/−17): analysis/lock_graph/gradle.py, tools/oracle_gradle.py, tests/test_lock_graph_gradle.py.
- `git diff 3fbc317 20542e3 -- analysis/lock_graph/gradle.py tools/oracle_gradle.py` — the paired fix (conflict branch + oracle 3-part path + docstrings; the F-RG-2 platform branches carry ZERO diff lines).

**Red-first reproduction (from the committed state alone):**
- Pre-fix code materializes from `git show 3fbc317:analysis/lock_graph/gradle.py` (review precedent: temp worktree or materialized module; the red run evidence `frg1/logs/red_run.txt` shows 8 failed / 52 passed at the pre-fix state).
- The genuine two-direction payload is byte-embedded in the test (`FRG1_PREFIX_PAYLOAD`) and preserved in full at `frg1/logs/combo_prefix_edges.json`; the full-report pre-fix payload is `frg1/logs/mockito_prefix_edges.json` (106 edges).

**Primary evidence (`audit_output/frg1/logs/`):**
- `red_run.txt` (8 red / 4 green exact) · `green_run.txt` (60/60) · `redos_module.txt` (25/25)
- `real_report_stdout.txt` + `mockito_oracle.txt` + `micrometer_oracle.txt` (mockito 103/103 exact; micrometer 516/516 exit 0 — FIRST exact agreement)
- `real_two_direction.txt` (real-level: pre-fix payload rejected exit 1 / post-fix accepted exit 0)
- `real_fullpipeline.txt` (downstream zero-leak both projects; join npm-only)
- `gates_driver_stdout.txt` (W1 43/43; npm `67e638d8` byte-exact; probe oracle two-direction; zero-leak)
- `full_regression.log` (27/5,069/67) + `failure_ids_norm.txt` (27/27 `f62c7e25`, byte-identical to `h1_ff/logs/ff_failure_ids_norm.txt`)

**Ledger cross-refs:** D-036 (decision), V-029 (validation). Prior state: D-035/V-027/V-028 (overnight run).

**Review boundaries:** read-only; the review verdict does NOT authorize
integration, push, production, or R3 — those remain separate approvals.
