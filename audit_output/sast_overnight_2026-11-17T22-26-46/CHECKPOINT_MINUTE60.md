# T0.3 Checkpoint — minute ~60 (2026-11-17)
HEAD: 6a07066eafb9efa116872ed47963110cc58cdc36 (feature/r2-multiecosystem-graph, unchanged)
Worktree: tracked-modified = 1 (pre-existing data/.vuln_cache.json); untracked = pre-existing evidence + this campaign's deliverables; stash 1; no refs moved.
Feature counts: see SAST_FEATURE_INVENTORY.md §1 (12 IMPLEMENTED_VERIFIED / 2 IMPLEMENTED_UNVERIFIED / 17 PARTIAL / 7 MISSING / 0 BLOCKED / 3 OUT_OF_SCOPE + spec-deltas).
Prioritized queue: SAST_ROADMAP.md (P0-1..P0-6, P1-1..P1-5, P2 list, deferred list).
Safe for unattended: P0-1..P0-6, P1-1..P1-5 (red-first, focused gates, identity-diffed baseline, explicit-path commits).
Blockers: none hard. Baseline decomposition: 27 = 10 Rust-dep + 11 missing-gitignored-artifacts + 2 audit-scope + 1 self-sbom + 3 SCA-class(out of scope).
Tests run this window: collection 5,178 (scoped clean / unscoped 4 shadow errors RED for P0-1); v02_normalizer 34/34 PASS (R3 resolved); 8 baseline diagnoses recorded.
