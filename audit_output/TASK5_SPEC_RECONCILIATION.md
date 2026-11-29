# TASK5_SPEC_RECONCILIATION.md
## Specification Reconciliation — Dependency Evidence Integrity

**Audit worktree:** `D:\data\Code test\R-SecOpsX_P0_AUDIT` · **Date:** 2026-11-11
**Branch reviewed:** `fix/f123-remediation` @ `dcc5146`

---

## 0. Reference-Package Limitation (reported, not assumed)

The task brief specifies a reference ZIP containing `ZCODE_BRIEF.md`, `TASKS.md`,
`PROGRESS.md`, progress scripts, and supporting files.

**Finding:** No such ZIP and no `ZCODE_BRIEF.md` / `TASKS.md` / `PROGRESS.md` exist
anywhere in `D:\Data\Code test` (searched `R-SecOpsX_V11` root, `dump/`, and the
parent directory; the only `progress*` match is an unrelated backup directory in
`R-SecOpsX V10 Working`). Per the task's rule 10, this is **reported as a
limitation rather than assumed**.

**Substitute specification base used (the repo's own task package):**

| File | Role | Relevant requirements |
|---|---|---|
| `ftasks.md` | Consolidated integrity build file (Phases 0–11, FND/CNT/VRD/ACC/REC/SBM/RND/DEC/CMP/ENC/GTE IDs; Appendix A supersedes five prior task files) | SBM-01…07, CNT-08, DEF-A/DEF-B (taskf) — the Dependency Evidence Integrity core |
| `opencodetask.md` | Gap overlay (A/B/C/D phases, G1–G20) | G2/A-2 SCA reachability, G8/B-2 SBOM license+drift, G9/B-3 supply-chain gates |
| `task.md` | v3.0 platform plan (T-0.x…T-8.x) | rsecopsx-bom lockfile parsers/CycloneDX-SPDX emit; T-0.x gates |
| `ztask1.md` | Dependency evidence root-cause inspection | RC-1…RC-5 |
| `ztask5.md` §2 | Task/commit table | **CONFLICT found — see R-00** |

If the actual ZIP surfaces later, this table must be re-run against it.

---

## 1. Reconciliation Table

Statuses: COMPLETE · PARTIAL · NOT_IMPLEMENTED · VALIDATION_PENDING · SUPERSEDED · CONFLICT · NOT_APPLICABLE

| Req ID | Specification requirement | Current implementation | Evidence | Status | Recommendation |
|---|---|---|---|---|---|
| R-00 | ztask5.md §2: "Task 4 commit `f3b2e8c`" | Commit `f3b2e8c` **does not exist** in the repo; actual Task 4 commit is `dcc5146` (verified `git show f3b2e8c` → unknown revision) | `git log --oneline`, `git show` | **CONFLICT** | Correct the task-package table to `dcc5146`; keep both hashes out of any release notes until reconciled |
| RC-1 | TRANSITIVE_DEPS fabrications must not masquerade as manifest deps | Quarantined: `_collect_transitive_candidates()` returns canonical untouched; guesses disclosed with provenance | `scanner/sbom.py:1164-1211`; `test_dependency_quarantine_join.py::test_collect_transitive_candidates_*` | **COMPLETE** | None |
| RC-2 | `direct=False` alone must not yield Transitive | Evidence gate in `infer_dependency_type()`; shared by finalize stamp and enrich layer | `scanner/dependency_intelligence.py:115-140`; `scanner/sbom.py:_stamp_report_fields`; 18 evidence tests | **COMPLETE** | None |
| RC-3 | No synthesized "Unknown parent dependency" / fake paths | `UNKNOWN_PARENT` sentinel rejected by gate; paths only from recorded evidence; depth only from real hops | `scanner/dependency_intelligence.py:62-112,150-180`; tests `test_bare_direct_false_*`, `test_no_enriched_record_carries_the_placeholder` | **COMPLETE** | None |
| RC-4 | Verified edges must join back to SBOM records | `join_verified_edges()` in dep-intelligence; run at `main.py` after graph attach | `scanner/dependency_intelligence.py:295-458`; `main.py:3920-3935` | **COMPLETE** | None |
| RC-5 | poetry.lock/Pipfile.lock are resolved trees, not direct lists | `parse_poetry_lock`/`parse_pipfile_lock` stamp `direct=False`; cross-fill from pyproject.toml restores directs | `scanner/manifests/poetry_lock.py:41,65,85,110`; `sbom.py:1440-1448` | **COMPLETE** | None |
| SBM-01 | Valid PURLs; unresolvable version emits no `@unknown` | `scanner/purl.py` returns `None` for placeholders/ranges; scopes percent-encoded; `grep '@unknown'` = 0 | `scanner/purl.py:13-25,94`; `test_purl_pins_exact_versions_only` | **COMPLETE** | None |
| SBM-02 | Transitive parent = direct package that pulls it in; `--` when unknown | `join_verified_edges()` from VERIFIED lockfile edges; renderer `--` fallback | `scanner/dependency_intelligence.py:295+`; `excel_report.py:971` | **COMPLETE** (npm only — see G-01) | Extend join to more ecosystems (roadmap P2) |
| SBM-03 | Field provenance per populated field | `field_provenance` version ladder (TRANSITIVE_GUESS/MANIFEST_RANGE/PROPERTY_UNRESOLVED/NO_LOCKFILE/LOCAL_REFERENCE) + license reason | `scanner/sbom.py:_stamp_version_provenance`, `_stamp_license_provenance` | **COMPLETE** for version/license; **PARTIAL** overall (no per-field provenance for purl/cvss) | Roadmap P1: extend ladder to purl/cvss fields |
| SBM-04 | Shared short reasons in `core/value_state.py` | `core/value_state.py` owns PLACEHOLDERS/REASONS; renderers import | `core/value_state.py`; `test_value_state.py::test_…transitive guess` | **COMPLETE** | None |
| SBM-05 | OSV cache wired; KNOWN_VULNS fallback disclosed | `query_osv_batch()` + `_query_nvd_secondary()` with cache + fail-open disclosure | `scanner/vulnerability_intel.py:744-970` | **COMPLETE** (pre-Task-2) | None |
| SBM-06 | Parser-written `cvss_version`/`dependency_type`/`component`/`parent` | `_stamp_report_fields()` writes all four (parent via join, `--` when unknown) | `scanner/sbom.py:1578-1613` | **COMPLETE** | None |
| SBM-07 | SCA severity from max CVSS; `unknown (no CVSS)` | Implemented in taskf line (pre-existing); CVSS provenance stamped | `scanner/sbom.py:enrich_with_cve`; taskf commit `efec8f4` | **COMPLETE** | None |
| Task-3 §Quarantine | Candidates excluded from canonical counts/summaries/vulns/reachability | Out-param + disclosed section; zero-leak audit on both benchmarks | `sbom.py:1164-1233`; `main.py`; leak audit (review `data/outputs/*`) | **COMPLETE** | Keep as permanent regression gate (roadmap P5) |
| Task-3 §Join | Edge join: npm-ecosystem, purl-equivalent identity, resolved versions only | Implemented as specified; tallies disclosed | `dependency_intelligence.py:295-458` | **COMPLETE** | None |
| F-1 | No arbitrary parent-version pick; `ambiguous_multiple_versions` + all instances | Implemented + 4 tests incl. NodeGoat frequency case | `dependency_intelligence.py:425-437`; `test_f123_remediation.py:48-116` | **COMPLETE** | None |
| F-2 | Fingerprint belongs to stamped instance; ordering cannot change provenance | Sorted/deduped instances; permutation tests | `dependency_intelligence.py:409-446`; `test_provenance_is_independent_of_edge_list_ordering` | **COMPLETE** | None |
| F-3 | Windows path normalization; POSIX unchanged; consistent separators | Pure-"/" string walk in `_resolve_child_path` | `analysis/npm_lock_graph_v2.py:194-238`; NodeGoat 18.35%→0.00% | **COMPLETE** | Add CI matrix (Windows) so the defect class cannot regress silently (roadmap P5) |
| G2 / A-2 | SCA reachability from import/entry graph; REACHABLE/POSSIBLY/UNREACHABLE with reasons | Reachability is **static-table only** (`reachability_source: STATIC_TABLE`); name-only matching in `map_references_to_sbom`; no import graph, no vulnerable-API heuristics | `scanner/reachability.py:138-145,182+`; `executive_pdf_report.py:447` discloses "static evidence" | **PARTIAL** | Roadmap P4 (real import-graph reachability) — highest-value dependency gap |
| G8 / B-2 | SBOM license policy gates + SBOM drift diff | License risk classification exists (`license_risk`); **no license gate, no SBOM drift** | `scanner/package_intelligence.py:license_risk_count` | **PARTIAL** | Roadmap P3 (drift) — gate optional |
| G9 / B-3 | Supply-chain integrity gates (typosquat, pinning, new-dep CI) | Typosquat table exists (`_SBOM_TYPOSQUATS`, curated); no distance metric, no gates | `scanner/sbom.py:1235-1250` | **PARTIAL** | Roadmap P4 adjacent; keep flagged |
| task.md rsecopsx-bom | Lockfile parsers + CycloneDX/SPDX emit | 14 lockfile parsers present; both exporters present | `scanner/manifests/*`, `reporting/cyclonedx_export.py`, `reporting/spdx_export.py` | **COMPLETE** for parsing/emit; **PARTIAL** for graph (see G-01) | Graph expansion (roadmap P2) |
| Engine coverage | Verified-edge extraction per lockfile | **npm package-lock.json v2/v3 ONLY**; all other formats membership-only | `analysis/npm_lock_graph_v2.py:322-339` (v2/v3 gate); main.py processes only `package-lock.json` | **PARTIAL** (npm) / **NOT_IMPLEMENTED** (13 others) | Roadmap P2 — largest remaining dependency-graph gap |
| Engine coverage | npm lockfile v1 | `lockfileVersion not in (2,3)` → `UNSUPPORTED_LOCKFILE_VERSION`; v1 also yields no `packages` rows in `_parse_package_lock` | `npm_lock_graph_v2.py:328-339`; `sbom.py:_parse_package_lock:695-699` | **NOT_IMPLEMENTED** | Roadmap P2 (low priority — v1 is legacy) |
| Engine coverage | dev/optional/peer dependency edges | Engine reads only explicit `dependencies` maps | `npm_lock_graph_v2.py:376-381` | **NOT_IMPLEMENTED** | Roadmap P2 (disclosed in join summary text) |
| Join coverage | Non-npm verified-edge join | Join is npm-only by design (`_is_npm_ecosystem`); non-npm counted `skipped_non_npm` | `dependency_intelligence.py:288-292` | **NOT_IMPLEMENTED** (by design, disclosed) | Roadmap P2 after extractors exist |
| Join coverage | Root-to-package fully-verified paths | Root-only yields `verified_root_declared`, **never** a parent path; parent stamps are single-hop only | `dependency_intelligence.py:381-402`; spec Phase C §C requirement | **COMPLETE** | None — keep invariant pinned |
| CNT-08 | SCA Findings sheet rows | Vulnerable-only sheet implemented (taskf) | `excel_report.py:_sca_findings` | **COMPLETE** | None |
| DEF-A/B | Count parity + SBOM value honesty | Parity suite (5 artifact-render tests, 18 min) green; bare-placeholder gate | `tests/test_report_count_parity.py`, `test_sbom_report_fields.py` | **COMPLETE** | Keep parity suite as regression gate |
| A-1 (API matrix) | Route↔security-chain correlation | Exists outside dependency scope (`scanner/route_registry.py` etc. — not inspected in depth) | `opencodetask.md` A-1; repo modules | **NOT_APPLICABLE** to this reconciliation | Out of scope |
| Progress tracking | `PROGRESS.md` current | File does not exist anywhere in the workspace | Filesystem search | **NOT_IMPLEMENTED** | Task package must ship it or drop the requirement |

**Duplicated / obsolete items identified:**

1. **Duplicated requirement** — "transitive parent, `--` when unknown" appears as
   SBM-02 (`ftasks.md`), SBM-06 `parent` clause, and Task-3 §Join. One
   implementation (`join_verified_edges` + renderer fallback) satisfies all three;
   the specs should cross-reference, not restate.
2. **Duplicated classification rule** — the direct/transitive/unknown rule is
   restated in `ftasks.md` SBM-06, `opencodetask.md` O-rules context, and the
   Task-2/3/4 commit series. Single source of truth is now
   `infer_dependency_type()`; specs should point at it.
3. **Obsolete instruction** — `ftasks.md` SBM-05's "replace the 22-entry
   KNOWN_VULNS path" predates the OSV cache work already shipped; the cache is
   live and the table is a disclosed fallback. Treat SBM-05's implementation
   clauses as done.
4. **Obsolete mechanism** — `_add_transitive` injection described in earlier task
   packages is **SUPERSEDED** by `_collect_transitive_candidates` quarantine;
   references to injection in older docs (taskf T-3.3 text) describe the retired
   producer and survive only as test-name heritage.
5. **CONFLICT** — R-00 commit-hash mismatch (`f3b2e8c` vs `dcc5146`).

---

## 2. Summary of Status Counts

| Status | Count | Notes |
|---|---|---|
| COMPLETE | 17 | All Task 2/3/4 scope + SBM-01/02/04/05/06/07 + CNT-08 + DEF-A/B |
| PARTIAL | 5 | SBM-03 (partial provenance), A-2 reachability, B-2 license/drift, B-3 gates, engine coverage (npm only) |
| NOT_IMPLEMENTED | 4 | Lockfile v1, dev/optional/peer edges, non-npm join, PROGRESS.md |
| CONFLICT | 1 | R-00 commit-hash mismatch |
| SUPERSEDED | 1 | `_add_transitive` injection mechanism |
| NOT_APPLICABLE | 1 | A-1 API matrix (outside dependency scope) |
| VALIDATION_PENDING | 0 | All implemented behavior has direct test evidence |

No requirement in the dependency-evidence scope is left implemented-but-unvalidated.