# R2_5_1_REMEDIATION_REPORT.md
## R2.5.1 — Bounded Ruby/Bundler Defect Remediation (F-R5-1/2/3) · 2026-11-14

**Authorization:** user-approved remediation of exactly the three findings
in `R2_5_FINAL_REVIEW.md`. **Branch:** `fix/r251-ruby-defects` (separate
branch per the mandate), created from `fa27704` (R2.5b) — the R2.5
commits remain on `feature/r2-multiecosystem-graph`; no merges, no
pushes, no history rewrites. NuGet and all other ecosystems untouched.

---

## 1. Root causes (verified at exact source lines before any change)

| Finding | Root cause | Fix |
|---|---|---|
| F-R5-1 (High) | `rubygems.py:154` — the provenance dict `{"GEM", "GIT", "PATH"}` lacked a `"PLUGIN"` entry while `_SECTIONS` (line 55) admitted PLUGIN → `KeyError` out of `extract()`; main.py wrapped it as EXTRACTION_ERROR with the wrong engine attribution | PLUGIN is a real Bundler section: `_SECTION_PROVENANCE` now maps PLUGIN → `source_kind="plugin"`; plugin gems resolve as normal instances with disclosed provenance |
| F-R5-2 (Medium) | `rubygems.py:211` — the specs universe stored bare versions (`name → [version]`), discarding the section provenance each resolved instance carries; cross-section edges (GEM parent → GIT/PATH child) emitted only parent-side provenance | The universe carries per-instance `(version, qualifiers)`; every resolved edge now discloses the resolved child's OWN source via `child_source_kind` / `child_source` / `child_revision` (comma-joined kinds when one version resolved from several sections) |
| F-R5-3 (Medium) | `rubygems.py:239` — ALL constraints went through `versions.satisfies`, whose documented numeric-prefix approximation strips platform suffixes on both sides → exact platform constraints (`= 1.14.0-x86_64-linux`) matched sibling variants → AMBIGUOUS | Exact NON-PLAIN-NUMERIC constraints now resolve by VERBATIM instance matching with NO numeric fallback (absent variants → NO_MATCHING_VERSION, never a sibling match); plain-numeric exacts and ranges keep the shared matcher; **versions.py untouched** — the refinement is Ruby-extractor-local resolution policy, separately justified: platform-variant selection is Bundler identity semantics, not version arithmetic |

## 2. Red-first evidence

Seven regression tests were written BEFORE the fix and failed at
`fa27704` exactly on the finding behaviors (PLUGIN KeyError; missing
child provenance; platform-exact AMBIGUOUS; absent-variant fallback).
After the fix: **28/28 ruby tests pass** (21 preserved + 7 new), all
pre-existing behaviors intact (range-constraint AMBIGUOUS preservation
test included).

## 3. Oracle update (independence preserved)

`tools/oracle_rubygems.py` implements the verbatim-platform rule
INDEPENDENTLY (own regex + candidate filtering — no extractor code or
assumptions reproduced). The pessimistic-interval engine is unchanged.
The oracle never had F-R5-1 (its own section walk already admitted
PLUGIN).

## 4. Validation results

| Gate | Result |
|---|---|
| Ruby suite (21 preserved + 7 new) | 28/28 PASS |
| NuGet suite | 16/16 PASS (untouched) |
| All previous ecosystem suites + join/CycloneDX/FND-03 | 265 passed |
| npm byte-stability | sha256 `682e6cae…` — identical to the R2.3-era hash |
| Real-corpus oracle (post-remediation) | **PASS 4/4**: railsgoat 246 edges = 232 VERIFIED / 10 AMBIGUOUS / 4 UNRESOLVED — identity and confidence results UNCHANGED from the pre-fix run; **all 232 VERIFIED edges now carry child provenance**; corpus locks + Gemfile envelope PASS |
| Full regression (this branch) | **5,009 passed / 27 failed / 67 skipped** (17:52) |
| Failure identities vs baseline | **27/27 identical, 0 new, 0 gone** |
| Test-count reconciliation | 5,002 + 7 new defs = **5,009 — exact** |
| Acceptance criteria | PLUGIN locks no longer crash ✓; child-side provenance retained ✓ (real evidence: 232 edges); exact platform constraints resolve correctly ✓ (positive + absent-variant negative); no fabricated/incorrect VERIFIED edges ✓ (railsgoat identity/confidence results unchanged); zero new regression failures ✓ |

## 5. Before-and-after

| Behavior | Before | After |
|---|---|---|
| PLUGIN-section lockfile | KeyError crash → mis-attributed envelope | Clean VERIFIED envelope; plugin gems disclosed `source_kind=plugin` |
| GEM parent → GIT/PATH child | child provenance absent | `child_source_kind` + `child_source`/`child_revision` from the resolved instance |
| One version resolved from several sections | silent single-instance assumption | `child_source_kind` comma-joins every resolving source kind |
| `= 1.14.0-x86_64-linux` vs two platform variants | AMBIGUOUS (both candidates) | VERIFIED the named variant |
| `= 1.14.0-x86_64-darwin` (absent variant) | numeric fallback matched siblings | UNRESOLVED NO_MATCHING_VERSION (verbatim, no fallback) |
| `~> 1.11` over a platform family | AMBIGUOUS | AMBIGUOUS (preserved) |
| railsgoat identity/confidence results | 232V/10A/4U | 232V/10A/4U (unchanged; provenance added) |

## 6. Outstanding limitations

All standing limitations unchanged and still registered: Gradle `(n)` F-1
(red-first prerequisite), pnpm/Go/Rust evidence tiers, R2.4 Low findings
F-R4-A/B/C, .NET lock tiers fixture-only, csproj dispatch. The two Info
items from the R2.5 review (F-R5-4 BUNDLED WITH tally, F-R5-5 nested-
constraint heuristic) remain open — they were NOT in this mandate.

## 7. Commits

| Branch | Commit | Files |
|---|---|---|
| `fix/r251-ruby-defects` | `cc28ddb` (single controlled commit) | `analysis/lock_graph/rubygems.py`, `tests/test_lock_graph_rubygems.py`, `tools/oracle_rubygems.py` |

`feature/r2-multiecosystem-graph` (with all R2.5 commits) is untouched.

## 8. Verdict

All five acceptance criteria pass with zero new regression failures.
**R2.5.1 delivered complete.** R2.6 requires separate approval. No
merge, no push. Stopping — awaiting explicit approval.
