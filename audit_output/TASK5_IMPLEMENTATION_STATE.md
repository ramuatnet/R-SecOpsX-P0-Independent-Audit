# TASK5_IMPLEMENTATION_STATE.md
## Actual Implementation State — Dependency Evidence Integrity

**Audit worktree:** `D:\data\Code test\R-SecOpsX_P0_AUDIT`
**Base commit:** `889170a` (Phase 0 complete)
**Inspection date:** 2026-11-11
**Branch under review:** `fix/f123-remediation` (commit `dcc5146`)

---

## 1. Current Branches and Commit Ancestry

| Commit | Branch | Description |
|---|---|---|
| `889170a` | `fix/report-integrity`, `main` | Phase 0 complete — drop ledger, one walk, span table, depth cap, regex budget, declarative rules, redaction, baseline |
| `efec8f4` | (ancestral) | `taskf`: report count parity + SBOM value honesty (DEF-A, DEF-B) |
| `8c7e036` | `fix/dependency-evidence-gate` | **Task 2**: Evidence-gated dependency classification (RC-2, RC-3, RC-5) |
| `d39b2aa` | `fix/dependency-quarantine-edge-join` | **Task 3**: Heuristic quarantine + verified-edge integration |
| `dcc5146` | `fix/f123-remediation` (HEAD) | **Task 4**: F-1/F-2/F-3 remediation (ambiguity, provenance, Windows path) |

**Note:** The three task commits (`8c7e036`, `d39b2aa`, `dcc5146`) form a linear chain on top of `889170a`. No merges, rebases, or cherry-picks. Pre-existing dirty files (`data/.vuln_cache.json`, untracked caches) preserved.

---

## 2. Task 2 — Evidence-Gated Dependency Classification (commit `8c7e036`)

**Files modified:**
- `scanner/dependency_intelligence.py` — core classification logic
- `scanner/sbom.py` — finalize stamp uses shared gate
- `scanner/manifests/poetry_lock.py` — lockfile rows stamp `direct=False`
- `scanner/package_intelligence.py` — summary counts via shared gate
- `tests/test_dependency_intelligence_evidence.py` — 18 new test cases

**Implemented behaviors:**
- `infer_dependency_type()` — single evidence gate; bare `direct=False`/`is_transitive` no longer yields "Transitive"; requires named parent, real path head, or lockfile membership
- `LOCKFILES` extended to 14 formats (cargo/uv/bun/deno/composer/gem/nuget added)
- `_stamp_report_fields()` calls `infer_dependency_type()` — finalize and enrich layers agree
- Poetry/Pipfile lock rows stamp `direct=False`; cross-fill from pyproject.toml restores directs
- `build_package_summary()` uses `infer_dependency_type()` — `sbom_summary` and `dependency_summary` agree
- `UNKNOWN_PARENT` sentinel replaces synthesized "Unknown parent dependency"; no parent fabrication

**Tests:** 18 cases in `test_dependency_intelligence_evidence.py` + 96 existing (sbom_report_fields, value_state, v14_ingest, licensing, django FP, phase1 SCA) + 5 count parity (full render)

---

## 3. Task 3 — Heuristic Quarantine + Verified-Edge Integration (commit `d39b2aa`)

**Files modified:**
- `scanner/sbom.py` — `_collect_transitive_candidates()` replaces `_add_transitive()`, out-param `heuristic_candidates`
- `scanner/dependency_intelligence.py` — `join_verified_edges()` implementation
- `main.py` — collects candidates, attaches `heuristic_dependency_candidates`, runs join, discloses `verified_edge_join`
- `tests/fixtures/count_parity/package-lock.json` — real lockfile row for parity fixture

**Implemented behaviors:**
- `_collect_transitive_candidates()` returns canonical list untouched; TRANSITIVE_DEPS guesses returned as candidates with provenance (`heuristic_source`, `heuristic_parent`, `heuristic_reason`) and `transitive_guess=True`, no `dependency_type` claim
- `generate_sbom()` and `finalize_sbom_packages()` accept optional `heuristic_candidates` out-param
- `main.py` discloses candidates as `payload["heuristic_dependency_candidates"]` (disclosure + source engine + count + candidates)
- `join_verified_edges()` matches VERIFIED edges on purl-equivalent identity (npm-normalized ecosystem + case-insensitive name + exact version)
- Population rules: single distinct parent → stamp parent/introduced_by/dependency_path + edge provenance; multiple parents → `ambiguous_multiple_parents` disclosure; root-only → `verified_root_declared`; direct records keep manifest introduction; unresolved versions/non-npm skipped
- Gates accept `verified_transitive` as evidence; main.py discloses `payload["verified_edge_join"]` tallies

**Tests:** 19 cases in `test_dependency_quarantine_join.py` + 18 Task-2 tests + 128 targeted + 76 lacework/advisory/single-walk + 5 parity (18 min render)

---

## 4. Task 4 — F-1/F-2/F-3 Remediation (commit `dcc5146`)

**Files modified:**
- `scanner/dependency_intelligence.py` — F-1/F-2 fixes in `join_verified_edges()`
- `analysis/npm_lock_graph_v2.py` — F-3 fix in `_resolve_child_path()`
- `main.py` — disclosure includes `ambiguous_parent_versions` tally
- `tests/test_f123_remediation.py` — 10 new regression tests

**F-1: Parent-instance ambiguity**
- When same parent name at multiple verified versions → `parent_resolution: "ambiguous_multiple_versions"` + `verified_parent_instances` with per-instance fingerprints/sources
- No definitive parent/introduced_by/dependency_path minted
- New summary tally `ambiguous_parent_versions` disclosed in main.py

**F-2: Fingerprint provenance**
- `verified_parent_instances` built sorted/deduped; `parent_edge_fingerprint`/`parent_edge_source` from stamped instance
- Permutation tests prove input ordering cannot change stamped values

**F-3: Windows npm resolution**
- `_resolve_child_path()` uses pure "/" string arithmetic (no `Path(*parts)` backslash join on Windows)
- **Measured:** NodeGoat engine edges wrong-resolution rate: **18.35% → 0.00%** (350/1907 → 0/1928)

**Tests:** 10 new in `test_f123_remediation.py` + 240 prior (all 250 green); full regression 27 failures = identical pre-existing baseline; NodeGoat oracle: 0 mismatches (681 parented, 77 F-1 disclosures, 277 multi-parent, 14 root-declared; 0 wrong/missing/invented)

---

## 5. Cross-Cutting Implementation Areas

### Dependency Classification
- **Location:** `scanner/dependency_intelligence.py:infer_dependency_type()`
- **Gate:** `infer_dependency_type()` — single source of truth for `dependency_type` (Direct/Transitive/Unknown)
- **Evidence vocabulary:** named parent, path head (package name, not filename), lockfile membership
- **No synthesis:** `UNKNOWN_PARENT` rejected; `dependency_path` only from recorded evidence; depth only from real hops
- **Summaries:** both `dependency_summary()` and `build_package_summary()` use `infer_dependency_type()` — counts agree

### SBOM Generation and Finalization
- **Entry point:** `generate_sbom(target_path, heuristic_candidates=None)` — one index walk, all parsers
- **Finalization:** `finalize_sbom_packages(packages, add_transitive=True, heuristic_candidates=None)` — shared tail (CVE enrichment, CPE, license, sort)
- **Quarantine:** `_collect_transitive_candidates()` separates TRANSITIVE_DEPS guesses; canonical SBOM untouched
- **Stamps:** `_stamp_report_fields()` calls `infer_dependency_type()` for `dependency_type`, `build_purl()` for purl, `cvss_version` from offline table

### Heuristic Candidate Quarantine
- **Function:** `_collect_transitive_candidates(packages)` → `(canonical, candidates)`
- **Candidate fields:** `transitive_guess=True`, `heuristic_source="TRANSITIVE_DEPS_TABLE"`, `heuristic_parent`, `heuristic_reason`, no `dependency_type`
- **Disclosure:** `heuristic_candidate_section()` → `payload["heuristic_dependency_candidates"]` (disclosure + TRANSITIVE_DEPS_TABLE_V1 + count + candidates)
- **Non-inflation:** candidates excluded from canonical SBOM, component counts, summaries, vulnerability counts, reachability

### Verified-Edge Integration
- **Function:** `join_verified_edges(sbom, edges)` → `{sbom, summary}`
- **Identity matching:** purl-equivalent (npm-normalized ecosystem + case-insensitive name + exact version)
- **Populations:**
  - Single parent, one version → parent/introduced_by/dependency_path + fingerprint/source
  - One parent name, multiple versions → `ambiguous_multiple_versions`, `verified_parent_instances` (per-instance fingerprint/source), no parent path
  - Multiple distinct parents → `ambiguous_multiple_parents`, `verified_parents`, per-instance fingerprint pairs
  - Root-only → `verified_root_declared`, no parent fields
  - Direct records → keep manifest introduction
  - Unresolved/non-npm → skipped and counted, never matched by name alone
- **Disclosure:** `payload["verified_edge_join"]` tallies + disclosure text

### Parent-Instance Ambiguity (F-1) & Fingerprint Provenance (F-2)
- **F-1:** `parent_resolution="ambiguous_multiple_versions"`, `verified_parent_instances` = list of `{parent, fingerprint, source}`; no definitive parent path
- **F-2:** `verified_parent_instances` sorted; `parent_edge_fingerprint`/`parent_edge_source` from the exact stamped instance; permutation tests prove ordering immunity

### npm Lockfile Graph Resolution
- **Function:** `_resolve_child_path(parent_path, child_name, package_nodes)` in `analysis/npm_lock_graph_v2.py`
- **F-3 fix:** walk uses pure "/" string arithmetic (`search_base.split("/")`, `"/".join()`); no `Path(*parts)` backslash join on Windows
- **Measured:** NodeGoat 1,907 edges → 0 wrong (was 350/1,907 = 18.35%)

### Package Identity and PURL Handling
- **Module:** `scanner/purl.py` — offline `purl(name, version, ecosystem) -> str | None`
- **Contract:** `None` for unresolvable (unknown, ranges, URLs, VCS, missing coord); npm scopes percent-encoded; Maven requires `group:artifact`; deterministic offline string arithmetic
- **Normalization:** `scanner/package_intelligence.py:normalize_ecosystem()` — case-insensitive ecosystem aliases

### Summary Generation
- **Two summaries, one rule:** `dependency_summary()` (dep-intelligence) and `build_package_summary()` (pkg-intelligence) both call `infer_dependency_type()`
- **Counts:** Direct/Transitive/Unknown + vulnerable splits

### CycloneDX & SPDX Exporters
- **CycloneDX:** `reporting/cyclonedx_export.py` — only VERIFIED edges serialized into `dependencies` section; `rsecopsx:dependency_graph_status/evidence` properties; component `rsecopsx:reachability_status/priority` properties
- **SPDX:** `reporting/spdx_export.py` — packages from SBOM with `dependency_type` in comments; annotations for advisories; document-level verdict annotations

### Excel, PDF, HTML, JSON Reports
- **Excel:** `reporting/excel_report.py` — SBOM sheet (Component/Version/PURL/Type/Parent/...); SCA Findings sheet (3 cols); SCA Priority sheet
- **PDF:** `reporting/pdf_report.py` — SBOM table (Type D/T letters, no Parent column by design); SCA Priority table; Reachability legend; Executive KPIs
- **HTML (triage SPA):** `reporting/triage_spa.py` — `triage_subset()` embeds findings/aggregates; static HTML+JS asset
- **JSON:** `clean_report.json` — full payload including `heuristic_dependency_candidates`, `verified_edge_join`, `dependency_summary`, `dependency_graph`

### Reachability & Vulnerability Enrichment
- **Reachability:** `scanner/reachability.py` — `analyze_reachability()` → `reachability_vulnerability_summary`, `reachability_priority` per finding; offline table only (no runtime)
- **Vulnerability age:** `scanner/vulnerability_age.py` — age buckets, KEV, EPSS
- **Exploitability decision:** `scanner/exploitability_decision.py` — `exploitability_decision` per finding

### Lockfile Coverage & Graph Extraction
| Ecosystem | Lockfile Parsers | Graph Extraction |
|---|---|---|
| npm | package-lock.json, yarn.lock, pnpm-lock.yaml, bun.lock, deno.lock | **Full** — `extract_verified_edges()` from `package-lock.json` v2/v3 only |
| Yarn | yarn.lock | Membership only (no graph) |
| pnpm | pnpm-lock.yaml | Membership only |
| Bun | bun.lock | Membership only |
| Deno | deno.lock | Membership only |
| Poetry | poetry.lock | Membership only |
| Pipfile | Pipfile.lock | Membership only |
| uv | uv.lock | Membership only |
| Cargo | Cargo.lock | Membership only |
| Maven | pom.xml | Membership only |
| Go | go.mod, go.sum | Membership only |
| Composer | composer.lock | Membership only |
| Gemfile | Gemfile.lock | Membership only |
| NuGet | packages.lock.json | Membership only |
| Bun | bun.lock | Membership only |

**Graph extraction is ONLY implemented for npm `package-lock.json` v2/v3.** All other lockfile parsers provide membership evidence only (lockfile name → Transitive via `LOCKFILES`).

### Test & Benchmark Evidence
| Artifact | Tests | Benchmark |
|---|---|---|
| Classification gate | 18 cases (`test_dependency_intelligence_evidence.py`) | — |
| Quarantine | 7 cases | — |
| Verified-edge join | 12 cases | — |
| F-1/F-2/F-3 | 10 cases | NodeGoat oracle: 0 mismatches |
| Producer contract | `test_sbom_report_fields.py` | `tests/fixtures/count_parity/` (real lockfile) |
| Parity | 5 artifact-render tests (18 min) | juice-shop (no lockfile), NodeGoat (lockfile v2, 1479 pkgs) |
| Full regression | 4,762 passed / 27 failed (pre-existing) | NodeGoat + juice-shop scans |

---

## 6. Limitations (Disclosed, Not Fixed)

1. **F-1 ambiguity disclosure only** — instance resolution requires build-time metadata scanner lacks; disclosed not resolved
2. **Engine graph coverage** — only npm `package-lock.json` v2/v3 yields verified edges; all other ecosystems membership-only
3. **Lockfile v1 unsupported** — `lockfileVersion: 1` yields no edges
4. **Non-npm ecosystems** — membership classification only; no verified-edge join
5. **Root/declared only** — direct records keep manifest introduction; graph edges don't overwrite
6. **POSIX latent** — F-3 fix uses pure "/" arithmetic; latent on POSIX, eliminated by fix
7. **No build-time metadata** — cannot resolve multi-version parent instances without external metadata
8. **Offline only** — verified-edge join from lockfile only; no runtime import graph correlation

---

## 7. Files Modified Across All Tasks

| File | Task 2 | Task 3 | Task 4 | Lines Changed |
|---|---|---|---|---|
| `scanner/dependency_intelligence.py` | ✓ | ✓ | ✓ | +270/-60 |
| `scanner/sbom.py` | ✓ | ✓ | | +131/-45 |
| `scanner/package_intelligence.py` | ✓ | | | +37/-15 |
| `scanner/manifests/poetry_lock.py` | ✓ | | | +24/-6 |
| `scanner/package_intelligence.py` (import) | ✓ | | | +4 |
| `scanner/sbom.py` (import) | ✓ | | | +3 |
| `scanner/manifests/poetry_lock.py` (3 sites) | ✓ | | | |
| `main.py` | | ✓ | ✓ | +43 |
| `analysis/npm_lock_graph_v2.py` | | | ✓ | +14/-2 |
| `scanner/dependency_intelligence.py` (Task 3) | | ✓ | | +178 |
| `tests/test_dependency_intelligence_evidence.py` | ✓ | | | +324 |
| `tests/test_dependency_quarantine_join.py` | | ✓ | | +302 |
| `tests/test_f123_remediation.py` | | | ✓ | +213 |
| `tests/test_sbom_report_fields.py` | ✓ | ✓ | | +24/-6 |
| `tests/fixtures/count_parity/package-lock.json` | | ✓ | | +21 |

**Total delta:** ~1,400 insertions, ~150 deletions across 14 files + 4 new test files

---

## 8. Current Validation Status

| Suite | Status | Notes |
|---|---|---|
| Targeted (Task 2/3/4 + parity) | ✅ 250 passed | New tests + existing suites |
| Full regression (4847 tests) | ⚠️ 27 failed | **Identical to base** (`d39b2aa`); zero new failures |
| NodeGoat benchmark | ✅ Passed | 1,091 components, 564 CycloneDX deps, 0 oracle mismatches |
| Juice Shop benchmark | ✅ Passed | 166 components, no lockfile, 0 candidates leaked |
| Parity (count_parity) | ✅ 5 passed | Full artifact render (18 min) |
| Artifact consistency | ✅ Verified | JSON=Excel=CycloneDX=quality counts agree |

**No new regressions introduced across any task.**