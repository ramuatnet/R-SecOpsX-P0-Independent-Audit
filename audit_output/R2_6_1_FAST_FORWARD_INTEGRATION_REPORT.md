# R2.6.1 — Fast-Forward Integration Report
## Explicitly Authorized Execution · 2026-11-15

**Status: INTEGRATION COMPLETE AND VERIFIED.** The explicitly authorized
fast-forward executed cleanly; every post-integration gate matches its
expected value. No merge commit, no history rewrite, no source changes
beyond the already-reviewed remediation commit.

---

## 1. Before/after commit references

| Ref | Before integration | After integration |
|---|---|---|
| `feature/r2-multiecosystem-graph` | `cc28ddb8562563ca6eb135bba6aca3c6e8d19aa3` | **`6dc55661daa8eaf69365076ea1d9ddd7a3e8bed7`** |
| `fix/r261-gradle-n-marker` | `6dc55661daa8eaf69365076ea1d9ddd7a3e8bed7` | `6dc55661…` (unchanged; residual pointer) |
| R1 tag `r1-validated-20261112` | `c350b0711c277bf4a08f81c3081234d13f48cbae` | unchanged ✓ |
| `git log` tip | `cc28ddb R2.5.1 …` | `6dc5566 R2.6.1 …` (parent `cc28ddb`) |

## 2. Phase 1 — immediate revalidation (all preconditions == preflight)

| Check | Command | Result |
|---|---|---|
| Source | `git rev-parse fix/r261-gradle-n-marker` | `6dc5566…` ✓ |
| Target | `git rev-parse feature/r2-multiecosystem-graph` | `cc28ddb…` ✓ (not advanced) |
| Parent | `git rev-parse 6dc5566^` | `cc28ddb…` ✓ |
| Ahead | `git rev-list --count target..source` | `1` ✓ |
| FF feasible | `git merge-base target source` | `cc28ddb…` == target tip ✓ |
| R1 tag | `git rev-parse r1-validated-20261112^{commit}` | `c350b07…` ✓ |
| Worktree | `git status --porcelain` | runtime cache + 6 untracked preserved ✓ |

No precondition differed from the approved preflight
(`R2_6_1_INTEGRATION_PREFLIGHT.md`).

## 3. Phase 2 — fast-forward execution [exit 0]

```
git checkout feature/r2-multiecosystem-graph   → "Switched to branch 'feature/r2-multiecosystem-graph'"
git merge --ff-only fix/r261-gradle-n-marker   → "Updating cc28ddb..6dc5566 / Fast-forward"
                                                 3 files changed, 275 insertions(+), 42 deletions(-)
MERGE_EXIT=0
```

No normal merge, rebase, cherry-pick, reset or force operation was used.

## 4. Phase 3 — integration verification [VERIFIED]

| Check | Command | Result |
|---|---|---|
| HEAD | `git rev-parse HEAD` | **`6dc55661daa8eaf69365076ea1d9ddd7a3e8bed7`** ✓ |
| Tree identity | `git diff 6dc5566 HEAD --stat` | **empty (0 lines)** — target tree == source commit tree ✓ |
| No merge commit | `git log --oneline -2`; `git rev-list --count cc28ddb..HEAD` | linear: `6dc5566` → `cc28ddb`; count = **1** ✓ |
| Remediation commit intact | `git log` | `6dc5566 R2.6.1: bounded Gradle (n) resolution remediation …` present as HEAD ✓ |
| R1 tag | `git rev-parse r1-validated-20261112^{commit}` | `c350b07…` unchanged ✓ |
| Worktree preservation | `git status --porcelain` | `M data/.vuln_cache.json` (pre-existing runtime cache) + 6 untracked preserved ✓ |

## 5. Phase 4 — post-integration validation [all VERIFIED]

| # | Gate | Command / evidence | Result |
|---|---|---|---|
| 1 | Gradle targeted tests | `pytest tests/test_lock_graph_gradle.py -q` | **20 passed / 0 failed** (12 existing + 8 R2.6.1) |
| 2 | Gradle independent oracle | comprehensive fixture → `ff_oracle_postfix.txt` | **exit 0 PASS** (4V+3U, 0 wrong/missing/mismatch) |
|   | (sensitivity) | pre-fix W1 payload → `ff_oracle_prefix.txt` | **exit 1 FAIL** (defect edge flagged — oracle still rejects the old behavior) |
| 3 | VERIFIED-only downstream | post-fix synthetic payload: gradle UNRESOLVED edge `gd-c→gd-d` | **CycloneDX dependency entries: 0; SPDX relationships: 0** — no fabricated relationship serialized; join VERIFIED-only |
| 4 | npm byte-stability | double-run + canonical vs stored artifact | **`67e638d8`, 1928 edges — identical** ✓ |
| 5 | Full regression | `pytest tests/ -q --tb=no -rf` → `ff_full_regression.log` | **27 failed / 5,017 passed / 67 skipped (35:28)** ✓ |
|   | Failure identities | normalized diff vs baseline | **EMPTY — 27/27 byte-identical** (`ff_failure_ids_norm.txt`, sha256 head `f62c7e25…`) ✓ |
|   | Count reconciliation | 5,009 (pre-R2.6.1) + 8 (new Gradle defs) = **5,017** exact ✓ |

Expected baseline (5,017 / 27 / 67, identities unchanged): **met exactly.**

## 6. Working-tree preservation evidence

`git status --porcelain` before and after the integration: identical —
`M data/.vuln_cache.json` (pre-existing runtime-cache behavior) plus the
same 6 untracked entries (`audit_output/`, `data/.intel_feed_cache.json`,
`data/.maven_pom_cache.json`, `data/outputs/`, juice-shop zip,
`p0_acceptance_out/`). No file was cleaned, reset, stashed or
overwritten.

## 7. Deviations and failures

**None.** Every precondition matched the approved preflight and every
post-integration gate matched its expected value on the first run.

## 8. Evidence index

| Artifact | Path |
|---|---|
| Full regression log | `r26_1_ff/logs/ff_full_regression.log` |
| Failure identities (normalized) | `r26_1_ff/logs/ff_failure_ids_norm.txt` |
| Oracle runs | `r26_1_ff/logs/ff_oracle_postfix.txt` (exit 0), `ff_oracle_prefix.txt` (exit 1) |
| Downstream + byte-stability | `r26_1_ff/logs/ff_downstream_byte_stability.txt` |
| Preflight (authorization basis) | `R2_6_1_INTEGRATION_PREFLIGHT.md` |
| Final review (acceptance basis) | `R2_6_1_FINAL_REVIEW.md` |

## 9. Post-integration state

- `feature/r2-multiecosystem-graph` @ `6dc5566…` now carries the
  R2.6.1 remediation on top of the closed R2 programme (R2.1–R2.6).
- `fix/r261-gradle-n-marker` remains at the same commit (residual
  pointer; disposition = separate approval, as with
  `fix/r251-ruby-defects`).
- **No push performed** — production/remote integration remains
  approval-gated.
- Open follow-ups unchanged: F-R1 (`(c)` semantics, R2.6.2-class),
  real-Gradle evidence generation, Low-hygiene batch, evidence
  establishment, production/push decision, R3.

**Stopping. R2.6.2 / R3 / production integration / push await explicit approval.**
