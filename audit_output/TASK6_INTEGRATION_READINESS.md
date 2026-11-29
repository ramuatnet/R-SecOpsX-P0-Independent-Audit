# TASK6_INTEGRATION_READINESS.md
## Integrated Release Readiness Validation — Final Report · 2026-11-12

**Worktree:** `D:\data\Code test\R-SecOpsX_P0_AUDIT` · **Branch:** `fix/r1-identity-purl` @ `c350b07`
**Scope of validation:** Tasks 2/3/4 (`8c7e036`, `d39b2aa`, `dcc5146`) + R1
(`bd14809`, `320e6cd`, `c350b07`) as one combined implementation. Validation
only — no source, test, fixture, or configuration change; no merge/push;
benchmark repositories untouched.

---

## 1. Executive summary

The combined dependency-evidence implementation is **stable, consistent and
reproducible**. Repository integrity is exact (single linear chain, scope-clean
commits, preserved worktree). The five-way evidence distinction survives the
combined pipeline with zero synthetic relationships detected. An independently
written lockfile edge oracle reproduces the engine's edges with 0 wrong, 0
invented, 0 missing. Full-regression failure identities are identical across
three runs spanning the whole history. Every benchmark reproduces its baseline.

**Final status: READY_WITH_DISCLOSED_LIMITATIONS** — no new regressions; every
remaining limitation is understood, disclosed, and registered with a phase
owner (see `TASK6_OUTSTANDING_RISKS.md`).

## 2. Commit and branch integrity — PASS

Single linear chain `889170a → 8c7e036 → d39b2aa → dcc5146 → bd14809 →
320e6cd → c350b07` (one parent each, verified); per-commit file inventories
match declared scope exactly; no unexpected source change vs HEAD; pre-existing
dirty/untracked state preserved. Details: `TASK6_COMMIT_ANCESTRY.md`.

## 3. Combined architecture assessment — PASS

The interactions hold as designed:

- **One classification rule.** `infer_dependency_type` is a thin wrapper over
  `dependency_type_evidence` (W2's internal factoring); finalize stamp, enrich
  layer and both summaries resolve through the same gate — proven by the
  identical Direct/Transitive counts in JSON, Excel and summaries on all three
  benchmarks.
- **Quarantine holds.** Heuristic candidates carry no `dependency_type` claim
  (0 violations), are identity-disjoint from canonical SBOM (juice-shop 2
  candidates, 0 overlap), and leak into no format (CycloneDX/SPDX/HTML all 0).
- **Verified ≠ root-to-package path.** 0 payload records carry a
  `dependency_path` longer than 2 hops; 0 paths contain `__root__`; every
  definitive parent stamp is paired with its edge fingerprint and source (0
  unpaired); ambiguous records mint no path at all. The independent oracle
  backs all 681 join stamps with real lockfile declarations.
- **No synthetic classification.** RailsGoat's 145 transitive rows carry
  `GATE_LOCKFILE_MEMBERSHIP` provenance — membership evidence, not guesses;
  0 Unknown rows on all benchmarks where evidence exists.
- **Provenance is reason-only** (0 state keys on populated fields) — no
  `value_state` resolution change; renderers consume none of the W2 fields.

## 4. R1 validation results — PASS

- **W1 CycloneDX:** synthetic root ships as `metadata.component` (bom-ref
  stable `pkg:npm/__root__`, name from scan target), never as an ordinary
  component; 0 dangling refs; endpoints resolve across all four classes
  (registry via exact-ref/purl-equivalent identity, root, workspace/file,
  dropped-and-counted); resolution tally disclosed
  (`rsecopsx:edge_ref_resolution`: 7,680/32/0). Registry/scoped consistency
  proven by tests + real artifacts; workspace/file endpoints covered by
  red-first tests (no workspace benchmark exists — risk #9). Schema support:
  the project's member-legality tests (CycloneDX 1.5 enums/keys) + Task 6
  structural checks; no bundled JSON schema in-repo (risk #8).
- **W3 Gemfile:** RailsGoat baseline reproduced exactly — 197 rows →
  **52 Direct / 145 Transitive / 0 Unknown**; direct flags come from the
  DEPENDENCIES section (38 declared names → 52 rows via platform variants,
  Bundler-consistent); 0 unresolved declarations → disclosure correctly
  silent; indentation is no longer any classification signal; GIT/PATH/PLUGIN
  limitation unchanged and registered (D-005).
- **W2 Provenance:** purl provenance 1,091/1,091 (NodeGoat) and 166/166
  (juice-shop); dependency-type provenance records the gate's evidence basis
  (52 GATE_MANIFEST_DIRECT + 145 GATE_LOCKFILE_MEMBERSHIP on RailsGoat);
  parent provenance on exactly the join-touched records (1,049 = 681 + 277 +
  77 + 14), echoing per-instance fingerprints/sources; reason-only entries
  verified; `value_state.resolve()` compatibility pinned by tests; parent-edge
  provenance is an immediate hop, never a root-to-package path.
- **Renderers/consumers:** parity render 5/5; Excel row/parent-cell counts
  byte-comparable with the `dcc5146` baseline artifact (727 parent cells
  including 46 pre-existing introduced_by renderings — D-007).

## 5. Benchmark comparisons — PASS

All baselines reproduced (full tables in `TASK6_BENCHMARK_COMPARISON.md`):
NodeGoat 1,091 rows / 681-277-77-28 join tallies / 0 wrong edges (independent
oracle, 0 invented, 0 missing, 0 root mismatches); juice-shop 166 rows / 2
disclosed candidates / 0 edges (no lockfile) / 0 dangling; RailsGoat 52/145
classification, summaries agree, 38 advisory-bearing rows, honest
`skipped_non_npm: 197`.

## 6. Regression failure-identity comparison — PASS

4,794 passed / 27 failed / 67 skipped in 18:15; failure identities **27/27
identical** across the `dcc5146` baseline, the R1 delivery run and this Task 6
run (identity files preserved in `audit_output/logs/`). The 27 are the
documented GAP-10 population, individually identified. New R1 tests: 32/32
green; parity render green. Details: `TASK6_REGRESSION_REPORT.md`.

## 7. Cross-format consistency — PASS

Checker: `audit_output/staging/crossformat_check.py`; logs
`task6_crossformat_*.txt` (EXIT=0 on all three scans, 17–18 checks each):

- Canonical identities covered by CycloneDX and SPDX; Excel row count ==
  payload rows (Legend/EPSS note rows identified and excluded).
- CycloneDX: 0 dangling refs; root as metadata.component; candidates excluded.
- Excel: Type renders only declared classes; definitive parents render their
  parent; ambiguous rows never render a parent as fact.
- Summaries agree (`direct_dependencies` == `direct_packages`, totals == rows).
- **Payload-visible vs rendered distinction:** parentage and ambiguity
  instance lists are payload-only (CycloneDX carries verified edges;
  SPDX intentionally carries none — GAP-05; Excel renders parent/introduced_by
  honestly; HTML triage excludes candidates by design).

## 8. Outstanding limitations

Consolidated in `TASK6_OUTSTANDING_RISKS.md`: npm-only extraction (GAP-01/02),
GIT/PATH/PLUGIN Gemfile sources (D-005), SPDX relationships (GAP-05),
ambiguity surfacing (GAP-08), static reachability (GAP-03), 27 pre-existing
failures (GAP-10), plus non-blocking risks (no workspace benchmark, platform
variant stamps, provenance visibility, no bundled CDX schema).

## 9. Integration recommendation

**READY_WITH_DISCLOSED_LIMITATIONS.** All required gates pass: repository
integrity, combined architecture invariants, R1 behavior, oracle-verified edge
correctness, benchmark reproduction, failure-identity regression discipline,
and cross-format consistency. The disclosed limitations are pre-existing scope
boundaries with registered phase owners, none of which affects the correctness
of what IS claimed: evidence-gated classification, quarantine, verified npm
parentage, ambiguity honesty, CycloneDX reference integrity, Gemfile
DEPENDENCIES classification, and per-field provenance.

Integration may proceed when explicitly authorized (merge of
`fix/r1-identity-purl`). No merge or push has been performed.
