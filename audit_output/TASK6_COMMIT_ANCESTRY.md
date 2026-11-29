# TASK6_COMMIT_ANCESTRY.md
## Phase A — Repository Integrity · 2026-11-12

**Worktree:** `D:\data\Code test\R-SecOpsX_P0_AUDIT` · validation only; nothing modified.

## 1. Branch and HEAD

| Item | Value |
|---|---|
| Current branch | `fix/r1-identity-purl` |
| HEAD | `c350b0711c277bf4a08f81c3081234d13f48cbae` |

## 2. Commit existence and parent-child relationships

All six references exist. Each has **exactly one parent** — the implementation
history IS a single linear chain; verified, not assumed:

```
889170a (Phase 0)
  └─ 8c7e036  Task 2 — evidence gate              parent 889170a
      └─ d39b2aa  Task 3 — quarantine + join      parent 8c7e036
          └─ dcc5146  Task 4 — F-1/F-2/F-3        parent d39b2aa
              └─ bd14809  R1 W1 — CycloneDX refs  parent dcc5146
                  └─ 320e6cd  R1 W3 — Gemfile     parent bd14809
                      └─ c350b07  R1 W2 — provenance  parent 320e6cd
```

Branch membership (`git branch --points-at`): `8c7e036` on
`fix/dependency-evidence-gate`; `d39b2aa` on
`fix/dependency-quarantine-edge-join`; `dcc5146` on `fix/f123-remediation`;
`c350b07` on `fix/r1-identity-purl`. `bd14809` and `320e6cd` are reachable
through the R1 branch's ancestry (no branch points at the intermediates —
normal for a linear branch tip). No merges, rebases, or cherry-picks anywhere
in the chain.

## 3. Changed-file inventory per commit (verified against declared scope)

| Commit | Files | Scope verdict |
|---|---|---|
| `8c7e036` | dependency_intelligence.py, manifests/poetry_lock.py, package_intelligence.py, sbom.py + evidence tests (+471/−32) | matches Task 2 scope |
| `d39b2aa` | main.py, dependency_intelligence.py, sbom.py + quarantine/join tests, parity fixture (+643/−42) | matches Task 3 scope |
| `dcc5146` | npm_lock_graph_v2.py, main.py, dependency_intelligence.py + F-123 tests (+281/−25) | matches Task 4 scope |
| `bd14809` | cyclonedx_export.py + ref-resolution tests (+328/−34) | matches W1 scope |
| `320e6cd` | gemfile_lock.py + classification tests (+171/−7) | matches W3 scope |
| `c350b07` | value_state.py, main.py, dependency_intelligence.py, sbom.py + provenance tests, vocabulary guard (+398/−24) | matches W2 scope |

No commit touches modules outside its declared workstream. All six commits are
preserved intact; `git diff HEAD` shows **no source change** relative to HEAD.

## 4. Worktree preservation

Pre-existing state preserved: modified `data/.vuln_cache.json` (cache file,
pre-dates this project; grows only through scan activity), untracked
`audit_output/`, `data/outputs/`, `data/.intel_feed_cache.json`,
`p0_acceptance_out/`, and the juice-shop report ZIP. No reset, no clean, no
deletions performed. No unexpected changes.
