# B-7 · Gemfile.lock GIT/PATH/PLUGIN Classification — Fixture Assessment (tasks.md §10)

**Date:** 2026-11-17 · **Type:** fixture/classification assessment — **NO implementation** (recorded disposition: `DEFER PENDING EVIDENCE` — B1_B7 assessment §B-7 item 13; no real-world fixture exists, so implementation would be fixture-only and remains authorization-gated)
**Finding:** D-005 (2026-11-11) — `PROJECT_DECISION_LOG.md`; assessment §B-7.

## 1. Current representation (verified this run)

Two parsers consume Gemfile.lock:

| Layer | File | GIT/PATH/PLUGIN representation today |
|---|---|---|
| **Membership parser** (B-7 target — SCA inventory rows) | `scanner/manifests/gemfile_lock.py` | Specs collected **only from the GEM section** (`current_section != "GEM"` skip, :65); section headers tracked (:46-51); GIT/PATH/PLUGIN gems surface only as "declared but unresolved" log disclosures (:97-101); no source_kind concept at all; directness = DEPENDENCIES membership (GAP-09 fix, intact) |
| **Graph extractor** (R2.5 — resolved dependency EDGES) | `analysis/lock_graph/rubygems.py` | **Already models all four sections**: `_SECTION_PROVENANCE = {"GEM": "registry", "GIT": "git", "PATH": "path", "PLUGIN": "plugin"}` (:44-45); per-instance provenance travels on edges incl. `source`/`revision` qualifiers (F-R5-2, verified this run: case-1 GIT gem → edge `source_kind="git"`; case-3 PATH gem → `source_kind="path"`) |

Corpus survey (assessment, unchanged): **no real-world GIT/PATH/PLUGIN-bearing Gemfile.lock exists in the accessible corpus** (railsgoat 737-line lock: zero such sections); the only in-worktree fixture is the R2.6 synthetic (FIXTURE-labeled).

## 2. Fixture inventory (six isolated cases, this directory)

Fixtures written as `fixture_<case>__Gemfile.lock`; probe `b7_probe.py`; raw results `b7_probe_result.json`. All ran through BOTH parsers (membership = observed behavior; graph = design reference).

| Case | Fixture content | Membership parser today (observed) | Red-first expected behavior (proposal) | Graph reference (observed) |
|---|---|---|---|---|
| 1. GIT, sufficient provenance | remote + revision + branch + spec `rails-forked (7.0.0 abc123de)`; declared with `!` | `rails-forked` **skipped** (only GEM `actionpack` collected, direct=False) — SCA inventory incomplete | collect with `source_kind="git"` + disclosed remote/revision/branch verbatim; `direct=True` (declared in DEPENDENCIES — **evidence-gated, not from GIT-section presence**) | edge `source_kind="git"` ✓ |
| 2. GIT, missing/ambiguous provenance | GIT section, spec present, **no remote/revision** | nothing collected | conservative: collect with `source_kind="git"` and **no fabricated** revision/remote (disclose "provenance incomplete" limitation) — or defer with explicit disclosure; never invent URL/revision | no edges (no child) |
| 3. PATH, local path evidence | `remote: vendor/gems/local_thing` + spec | `local_thing` **skipped** (only GEM `other_dep` collected) | collect with `source_kind="path"` + disclosed local path; directness DEPENDENCIES-gated | edge `source_kind="path"` ✓ |
| 4. PATH, missing target | PATH section, no `remote:` | nothing collected | conservative: collect with `source_kind="path"`, path absent (never guessed) | no edges |
| 5. PLUGIN, explicit metadata | PLUGIN section + remote | `bundler-plugin-gem` **skipped** | collect with `source_kind="plugin"` (F-R5-1 graph precedent: PLUGIN is a real Bundler section whose gems are resolved instances) | no edges (no child) |
| 6. Plugin-like names, must NOT misclassify | GEM gems named `my-plugin-tools`/`plugins-manager` + PATH gem named `plugin_loader_sim` | GEM gems collected direct=True; PATH gem **skipped** | post-implementation: `source_kind` derives **exclusively from the section header** (`_SECTION_PROVENANCE`), never from the gem name — `my-plugin-tools` stays `registry`, `plugin_loader_sim` stays `path` | (no edges — no children) |

**Preservation baseline (this run):** `python -m pytest -q tests/test_gemfile_lock_classification.py tests/test_lock_graph_rubygems.py tests/test_g7_ruby_solidity_20261023.py` → **56 passed / 0 failed / 0 skipped** (fixtures live outside the repo; parser untouched).

## 3. Red-first summary

Cases 1/3/5 demonstrate the gap decisively: external-source gems that ARE declared (and in case 1 even carry full git provenance) never reach the SCA inventory — the parser's own log discloses them as unresolved, but no classification row exists. Case 6 pins the anti-misclassification requirement for the future implementation. Cases 2/4 pin conservatism (never fabricate provenance; incomplete evidence disclosed, not invented).

## 4. Implementation proposal (authorization-gated — disposition stands)

If the design decision "fixture-only validation is acceptable" is later authorized (the assessment's open approval point):

1. **Scope:** `scanner/manifests/gemfile_lock.py` only — collect specs from GIT/PATH/PLUGIN sections with `source_kind` from `_SECTION_PROVENANCE`-equivalent mapping; carry `source`/`revision` verbatim when present; **no** inference of directness from section presence (DEPENDENCIES remains the only directness authority — GAP-09 untouched); **no** fabricated provenance for cases 2/4 (fields absent = disclosed limitation).
2. **Tests (red-first):** the six fixtures above as committed test fixtures (explicitly FIXTURE-labeled — no real-corpus claim); GEM/DEPENDENCIES behavior byte-unchanged (existing 56-test baseline must stay green).
3. **Oracle pairing:** none needed for the membership parser (classification tests consume rows directly); the graph side already reconciles real-corpus provenance (railsgoat oracle) and is untouched.
4. **Gates:** Ruby suites 56/56; full regression identities `f62c7e25` unchanged; `git diff --check`.
5. **Disclosure:** report/payload labels for GIT/PATH/PLUGIN-sourced inventory rows must carry the FIXTURE-only caveat until a real corpus lock is acquired (evidence-task remains the preferred path per the recorded disposition).

## 5. Acceptance (tasks.md §10)

Classification behavior assessed with deterministic, evidence-backed fixtures; conservatism pinned for incomplete provenance; directness kept evidence-gated (DEPENDENCIES only); no provenance fabricated; no implementation performed (deferred per the recorded disposition) — **PARTIAL: fixture inventory + red-first expectations + proposal delivered; implementation BLOCKED pending the fixture-only design decision.**
