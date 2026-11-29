# TASK6_BENCHMARK_COMPARISON.md
## Phase D — Benchmark Validation · 2026-11-12

Fresh scans at `c350b07` (all EXIT=0, logs in `audit_output/logs/`, artifacts
in `data/outputs/task6_*`). Benchmark repositories unmodified. Prior baselines:
Task 4 (`dcc5146`) and R1 delivery runs (2026-11-11, `data/outputs/r1_*`).

## NodeGoat (npm multi-level dependency resolution)

| Metric | Task 4 baseline | R1 run | Task 6 fresh | Verdict |
|---|---|---|---|---|
| Incorrect (wrong-resolution) edges | 0 / 1,928 | — | **0** | ✅ stable |
| Canonical SBOM rows | 1,091 | 1,091 | 1,091 | ✅ |
| Join parented / multi-parent / version-ambiguous | 681 / 277 / 77 | 681 / 277 / 77 | 681 / 277 / 77 | ✅ reproducible |
| Join unmatched / non-npm | 28 / 0 | 28 / 0 | 28 / 0 | ✅ |
| CycloneDX components | — | 1,135 | 1,135 | ✅ |
| Dangling refs | — | 0 | **0** | ✅ |
| Ref tally resolved / root-mapped / dropped | — | 7,680 / 32 / 0 | 7,680 / 32 / 0 | ✅ |
| Provenance rows (dependency_type / purl / parent) | — | 1,091 / 1,091 / 1,049 | 1,091 / 1,091 / 1,049 | ✅ |
| Heuristic candidates leaked | 0 | 0 | 0 | ✅ |

### Independent edge oracle (new validation instrument, 2026-11-12)

`audit_output/staging/oracle_nodegoat.py` re-implements package-lock v2
parent→child resolution from first principles **without importing the
engine**, and compares against the payload's engine edges and join stamps.
Result on both the R1-run payload and the fresh Task 6 payload
(`logs/task6_oracle_nodegoat.txt`, `task6_oracle_fresh.txt`, EXIT=0):

- 563 oracle parents == 563 engine parents; 16 root declarations == 16 root edges
- **WRONG resolutions: 0 · INVENTED edges: 0 · MISSING edges: 0 · ROOT mismatches: 0**
- **JOIN stamps unbacked by an oracle edge: 0** (every parent claim is backed)

Independently reproduces the Task 4 result (0/1,928 wrong edges) with fresh
logic, and proves parent-ambiguity fingerprints pair with real declarations.

## Juice Shop

| Metric | Task 3 baseline | Task 6 fresh | Verdict |
|---|---|---|---|
| Canonical SBOM components | 166 | 166 | ✅ |
| Heuristic candidates (disclosed separately) | 2 | 2, identity-disjoint from SBOM | ✅ |
| Dependency graph edges (no lockfile) | 0 | 0 | ✅ expected |
| Dangling refs | — | 0 | ✅ |
| Candidate leakage into CycloneDX / SPDX / HTML | 0 | 0 / 0 / 0 | ✅ |
| Provenance coverage | — | 166/166 dependency_type + purl; 0 parent (no edges) | ✅ |

## RailsGoat (Gemfile classification, first full-scan validation)

| Metric | R1 baseline (parser probe) | Task 6 fresh scan | Verdict |
|---|---|---|---|
| Gemfile.lock rows | 197 | 197 | ✅ |
| Direct / Transitive | 52 / 145 | **52 / 145 / 0 Unknown** | ✅ exact match |
| Classification provenance reasons | — | 52 GATE_MANIFEST_DIRECT + 145 GATE_LOCKFILE_MEMBERSHIP | ✅ gate bases |
| DEPENDENCIES authority | — | 38 declared names → 52 direct rows (platform variants matched by name, Bundler-consistent); 0 unresolved → disclosure correctly silent | ✅ |
| Indentation as signal | removed | none — undeclared 4-indent specs classify Transitive | ✅ |
| Vulnerability enrichment | — | 38 advisory-bearing gem rows | ✅ working |
| Summary consistency | — | sbom 52/145 == dependency 52/145 | ✅ |
| Verified-edge join | — | parented 0, skipped_non_npm 197 (honest: no Ruby extractor) | ✅ |
| Cross-format checks | — | 18 PASS / 0 FAIL incl. HTML triage | ✅ |

## Verdict

All three benchmarks reproduce their baselines exactly; the independent oracle
confirms edge correctness with fresh logic; classification, summaries,
enrichment and disclosure behave identically across runs. **Phase D gate: PASS.**
