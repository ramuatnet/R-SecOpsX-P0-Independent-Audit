# R1_IMPLEMENTATION_PROPOSAL.md
## Phase R1 — Canonical Package Identity and PURL Completion

**Worktree:** `D:\data\Code test\R-SecOpsX_P0_AUDIT` · **Date:** 2026-11-11
**Baseline:** `fix/f123-remediation` @ `dcc5146` · **Proposed branch:** `fix/r1-identity-purl`
**Status:** PROPOSAL ONLY — awaiting explicit approval. Nothing is implemented by this document.

Derived from `TASK5_ROADMAP.md` Phase R1 (GAP-04, GAP-09, GAP-14). Every current-state
claim below was verified against the working tree at `dcc5146` during proposal
preparation (2026-11-11).

---

## 1. Objective

One identity system, provenance on every populated SBOM field, and the CycloneDX
scoped-ref defect closed. Three work items, all inside the existing single-gate /
single-PURL-authority / single-join architecture. No new normalization system, no
classifier changes, no join changes.

## 2. Verified current state

| # | Finding | Evidence (file:line) |
|---|---|---|
| 1 | **CycloneDX scoped-ref mismatch (GAP-04).** `dependencies[]` refs are raw engine edge ids; component `bom-ref`s come from `scanner.purl`, which percent-encodes npm scopes (`%40`). The engine emits raw `pkg:npm/{name}@{v}` (raw `@` for scoped names). On scoped trees a `dependsOn` entry can fail to resolve to any component ref. Unscoped trees coincide and are unaffected. | `reporting/cyclonedx_export.py:519-530` (refs = `edge["parent"]/edge["child"]` verbatim) vs `cyclonedx_export.py:24-31,34-64` (`_bom_ref`→`_purl`); `analysis/npm_lock_graph_v2.py:47` (raw id format); `scanner/purl.py:94+` (percent-encoding authority) |
| 2 | **Per-field provenance covers version and license only (GAP-14).** purl, cvss, dependency_type and parent have no `field_provenance` entries. Parent already carries `parent_edge_fingerprint`/`parent_edge_source` (Task 4) — evidence exists, just not exposed in the provenance map. | `scanner/sbom.py:1530-1549` (`_stamp_version_provenance`), `sbom.py:1552-1574` (`_stamp_license_provenance`), `sbom.py:1577+` (`_stamp_report_fields` stamps purl/cvss/dependency_type with no provenance) |
| 3 | **Gemfile.lock direct-stamp is evidence-inconsistent (GAP-09), confirmed on real trees.** The parser stamps `direct = (indent <= 4)`, but in a real Gemfile.lock the `specs:` section is a flat list — every version-pinned gem (direct AND transitive) sits at 4-space indent, while the authoritative direct list is the `DEPENDENCIES` section, which the parser never reads. Measured: RailsGoat — 197 specs at 4-indent, all stamped `direct=True`, vs a DEPENDENCIES section naming a subset; corpus fixture `vulnerable/Gemfile.lock` — only `rails` is declared, yet `actioncable`/`actionpack` (pulled in by rails) are stamped direct. `direct=True` bypasses the evidence gate, so transitive rows classify as Direct with no evidence. | `scanner/manifests/gemfile_lock.py:66` (`"direct": indent <= 4`); `railsgoat-main/Gemfile.lock` (indent census + DEPENDENCIES at line 494); `tests/vuln-test-corpus/sca/rubygems/vulnerable/Gemfile.lock` |
| 4 | Corpus ground-truth files assert SCA findings only, not `direct` flags — no fixture collision expected, verified as a W3 gate step regardless. | `vulnerable/Gemfile.lock.ground_truth.json` (`expected_findings` only) |

## 3. Work items

### W1 — GAP-04: resolve `dependencies[]` refs to component bom-refs

**File:** `reporting/cyclonedx_export.py` only.

**Approach (exporter-local, no new system):**
1. Build a resolution map from the components already serialized: bom-ref →
   purl-equivalent identity (ecosystem, name, version), plus each component's
   purl/bom-ref string.
2. For each VERIFIED edge endpoint, resolve in order: exact bom-ref match →
   purl string match (normalizing the raw engine purl with the same rules
   `scanner.purl` applies) → purl-equivalent triple match.
3. Resolved endpoints replace the raw strings in `ref`/`dependsOn`; endpoints
   that resolve to nothing are dropped and counted in a new disclosed tally
   (`unresolved_edge_refs`) — no dangling refs, no invented refs.
4. Output shape unchanged (values only); `graph_status` semantics unchanged.

**Tests (red-first, new `tests/test_cyclonedx_ref_resolution.py`):**
- Positive: `@scope/pkg` round-trip fixture — every `dependsOn` entry resolves
  to a component bom-ref in the same document (scoped + unscoped mixed tree).
- Negative: an edge naming an absent/unresolvable component is dropped and
  tallied, never serialized as a dangling ref.

### W2 — GAP-14: extend `field_provenance` to purl, cvss, dependency_type, parent

**Files:** `scanner/sbom.py` (`_stamp_report_fields` path, provenance helpers);
shared reason vocabulary stays in `core/value_state.py` (SBM-04 contract).

**Per-field source (additive dict keys; existing entries — e.g. an ingest
adapter's — remain authoritative; no invented reasons):**

| Field | Provenance written |
|---|---|
| `purl` | derived-from-identity when `scanner.purl` built it; absence reason when it returned `None` (unresolvable version/name/ecosystem) |
| `cvss` | offline-table source where `enrich_with_cve` stamped the score; absence reason where no offline record exists |
| `dependency_type` | the evidence class the gate fired on (manifest-direct / named parent / path head / lockfile membership / verified-transitive / no-evidence) — gate gains an additive evidence-basis return; both existing readers keep their behavior |
| `parent` | echoes the already-stamped `parent_edge_source`/fingerprint for definitive parents; absence reason keyed to `parent_resolution` (`ambiguous_*`, `verified_root_declared`, none) |

**Tests (extend `tests/test_sbom_report_fields.py`):**
- Positive: manifest-range record carries provenance for all five fields.
- Negative: genuinely absent fields get no fabricated entries; existing
  version/license entries are never overwritten.

### W3 — GAP-09: Gemfile.lock direct-stamp moves to DEPENDENCIES evidence

**File:** `scanner/manifests/gemfile_lock.py` (parser only; gate and classifier
untouched).

**Approach:**
1. Red-first audit test built from the RailsGoat tree and the corpus fixtures:
   transitive-only gems must not carry `direct=True`.
2. Parse the `DEPENDENCIES` section as the declared-direct set (covers GEM,
   GIT, PATH, PLUGIN sources — Bundler lists all user-declared gems there).
3. Specs listed in DEPENDENCIES keep `direct=True`; all other resolved specs
   stamp `direct=False` — matching the resolved-tree semantics already applied
   to poetry.lock/Pipfile.lock (RC-5). The gate then classifies them via
   lockfile-membership evidence (Gemfile.lock is in `LOCKFILES`).
4. Constraint lines at deeper indent remain skipped (existing range guard).
5. Re-verify both Ruby corpus ground-truth files still pass (finding #4 above).

**Disclosures required (ground rules 2 & 7):** before/after Direct↔Transitive
deltas on RailsGoat + both corpus fixtures, stated in the commit message.

## 4. Out of scope

- Extractor expansion, non-npm join, SPDX relationships, tally split, ambiguity
  surfacing (roadmap R2/R3).
- Any change to `infer_dependency_type()` semantics, `join_verified_edges()`
  matching, or a second normalization/PURL system.
- No merge, no push; pre-existing dirty and untracked files untouched.

## 5. Regression gates and benchmark acceptance

| Gate | Criterion |
|---|---|
| Targeted suite | existing 250 tests + new W1/W2/W3 tests all green |
| CycloneDX round-trip | `test_cvss_cyclonedx` suite green |
| Count parity | 5-test full-render parity suite green |
| Full regression | failure-set diff vs committed 27-failure baseline — zero new failures |
| NodeGoat + juice-shop re-scan | `dependencies[]` ref resolution 100% (currently <100% on scoped trees); artifact counts still agree across JSON/Excel/CycloneDX |
| Gemfile corpus re-scan | disclosed Direct↔Transitive delta; SCA findings unchanged |

## 6. Risks

1. CycloneDX consumers keyed to the raw-ref form would see normalized refs —
   spec-correct (refs must resolve to bom-refs); values-only change.
2. W3 shifts Ruby rows Direct→Transitive on real estates — changes Direct/Transitive
   KPIs, not vulnerability detection; disclosed per ground rule 7.
3. W2's evidence-basis return touches the gate's signature — additive only, both
   existing readers updated in the same commit; covered by the 18 evidence tests.

## 7. Commit plan

Branch `fix/r1-identity-purl` off `dcc5146` in the P0_AUDIT worktree; three
commits (W1, W2, W3), each red-first tests + implementation + disclosure.
`audit_output/PROJECT_SESSION_HANDOVER.md` updated at each milestone.

---

**Approval requested for exactly this scope (W1 + W2 + W3, three commits, no
merge/push). Any scope change returns to review.**
