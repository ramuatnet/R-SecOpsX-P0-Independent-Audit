# R1_PROPOSAL_TECHNICAL_REVIEW.md
## Technical Review of `R1_IMPLEMENTATION_PROPOSAL.md` — W1/W2/W3

**Worktree:** `D:\data\Code test\R-SecOpsX_P0_AUDIT` · **Date:** 2026-11-11
**Baseline:** `dcc5146` · **Mode:** proposal review only — no source, test, or
fixture changes; no branch; no commits. All claims below verified by code
inspection or artifact measurement at `dcc5146` on 2026-11-11.

---

## 1. Overall R1 assessment

**APPROVABLE WITH FOUR REVISIONS** to the proposal before implementation:

1. **W1 scope correction:** the scoped-ref mismatch is real but is NOT the only
   unresolved-endpoint class. Engine endpoints also include `pkg:npm-workspace/…`,
   `pkg:npm-file/…` (`npm_lock_graph_v2.py:509,516`) and `pkg:npm/__root__`
   (`:391`). The root case is handled today by a **deliberate** synthetic
   component (`cyclonedx_export.py:471-488`, verified in the NodeGoat artifact:
   `application / bom-ref: pkg:npm/__root__ / version: unknown`); workspace and
   file-path endpoints have no component counterpart and would dangle on
   workspace trees. W1's resolution layer must define behavior for all four
   endpoint classes, not just `%40` encoding.
2. **W1 design constraint:** `core/value_state.py:203-233` proves provenance
   `state` overrides the resolution ladder — W2 entries for populated fields
   must be **reason/source-only** (no `state` key) or rendering changes.
3. **W3 scope boundary:** the parser collects **GEM-section specs only**
   (`gemfile_lock.py:46-47`); GIT/PATH/PLUGIN-sourced gems are absent from the
   SBOM entirely (pre-existing, separate limitation). W3 minimal scope = GEM
   section stamping; GIT/PATH absence disclosed, registered separately.
4. **Corpus note (not a gap):** NodeGoat payload holds 3,856 edges = 2 × 1,928
   because the corpus tree contains the same `package-lock.json` twice
   (`NodeGoat-master/package-lock.json` and nested `NodeGoat-master/NodeGoat-master/package-lock.json`,
   a double-extraction artifact). Engine dedupe is sound (`seen` fingerprint
   guard, `npm_lock_graph_v2.py:535-540`); exporter and join handle it
   correctly. No engine fix needed; record in the corpus README.

Assessment basis: W1 verified against a real artifact (measured, not assumed);
W2 verified against the gate and value_state contract; W3 verified against two
real Gemfile.lock trees; all three satisfy the roadmap's R1 objective without
touching the single-gate / single-PURL-authority / single-join invariants.

## 2. W1 — CycloneDX scoped PURL reference consistency

- **Root cause:** two ref vocabularies in one exporter. Component bom-refs come
  from `_bom_ref` → `_purl` → `scanner/purl.py:136-141`, which percent-encodes
  npm scopes (`@` → `%40`, `safe="/"`) and omits the version only when
  unresolvable. Graph refs are raw engine ids `pkg:npm/{name}@{version}`
  (`npm_lock_graph_v2.py:47-49`) serialized verbatim
  (`cyclonedx_export.py:519-530`).
- **Current vs expected:** measured on NodeGoat `Security_CycloneDX.json`:
  1,136 components, 564 dependency entries, 1,928 dependsOn edges, **0 dangling
  refs** (unscoped tree — both vocabularies coincide). On scoped trees the same
  code yields a `dependsOn: "pkg:npm/@scope/x@1.0.0"` that matches no
  `%40`-encoded bom-ref. Expected: every ref/dependsOn resolves to a component
  bom-ref in the same document, or is dropped-and-counted with disclosure.
- **Affected:** `reporting/cyclonedx_export.py` only (single consumer-side
  module). Vulnerability `affects` refs already use `_bom_ref`
  (`cyclonedx_export.py:312`) — consistent. Downstream consumers: CycloneDX
  dependency-graph UIs, SBOM quality tools (spec requires refs resolve to
  bom-refs).
- **Minimal design:** build a resolution map of serialized components
  (bom-ref + purl-equivalent triple + purl string); resolve each edge endpoint
  in order: exact bom-ref → purl-normalized match (apply `scanner.purl`
  encoding rules to the raw engine id) → purl-equivalent triple. Endpoint
  classes: (a) registry ids — normalize; (b) `pkg:npm/__root__` — keep current
  synthetic-component mapping (deliberate design) **or** map to
  `metadata.component` (spec-idiomatic alternative; approval decision, default
  = keep); (c) workspace/file ids — resolve to the workspace member's
  registry identity when one exists, else drop-and-count; (d) unresolvable —
  drop-and-count into new disclosed tally `unresolved_edge_refs`. Output shape
  and `graph_status` semantics unchanged.
- **Tests:** positive — `@scope/pkg` round-trip fixture (mixed scoped/unscoped
  tree): every dependsOn ∈ component bom-refs. Negative — unresolvable endpoint
  dropped and tallied, never serialized; workspace-only endpoint disclosed.
  Existing `test_cvss_cyclonedx` suite must stay green.
- **Compatibility:** values-only change. Unscoped trees produce byte-identical
  refs (verified coincidence); scoped trees change from dangling to resolved —
  strictly more spec-compliant.
- **Acceptance:** NodeGoat re-scan diff on `dependencies[]` = empty; scoped
  fixture resolution rate 100%; `unresolved_edge_refs` present and accurate.
- **Task interactions:** consumer of Task 3/4's edge payload only; no gate,
  join, or extractor change.

## 3. W2 — Verified dependency-edge provenance

- **Root cause:** `field_provenance` is produced only by
  `_stamp_version_provenance` (`sbom.py:1530-1549`) and
  `_stamp_license_provenance` (`sbom.py:1552-1574`); `_stamp_report_fields`
  (`sbom.py:1577+`) writes purl, cvss_version, dependency_type, parent with no
  provenance entries (GAP-14).
- **Current provenance fields:** `field_provenance.version` (reason ladder:
  TRANSITIVE_GUESS / MANIFEST_RANGE / PROPERTY_UNRESOLVED / NO_LOCKFILE /
  LOCAL_REFERENCE) and `field_provenance.license` (TRANSITIVE_GUESS /
  PROPERTY_UNRESOLVED, reason-only so a filled license still resolves VALUE).
- **Proposed additions** (additive keys, existing entries authoritative):
  - `purl` — derived-from-identity when `scanner.purl` built it; `state:
    UNKNOWN` + reason where it returned `None`.
  - `cvss` — offline-table source where `enrich_with_cve` stamped
    (`sbom.py:1603-1609` gates on that marker); absence reason otherwise.
  - `dependency_type` — evidence-basis via a NEW additive helper
    `_explain_dependency_type()` mirroring `infer_dependency_type()`
    (`dependency_intelligence.py:100-140`) branches: manifest-direct flag /
    transitive evidence class (verified-transitive, named parent, path head,
    lockfile membership) / DIRECT_MANIFESTS or LOCKFILES membership / no
    evidence. **The gate's signature and behavior stay untouched** — both
    existing readers unchanged; mirror drift guarded by a consistency test.
  - `parent` — echoes already-stamped `parent_edge_source` /
    `parent_edge_fingerprint` (`dependency_intelligence.py:450-451`); absence
    entries keyed to `parent_resolution` (`ambiguous_multiple_versions:436`,
    `ambiguous_multiple_parents:457`, root-declared, none).
- **Critical distinction preserved:** a verified parent-child edge is stamped
  as a **single-hop** parent (`[parent@v, child@v]`) plus edge fingerprint;
  provenance will record exactly that hop and its source — never a
  root-to-package path claim. Root-declared rows stay `verified_root_declared`
  with no parent fields; ambiguous rows keep the instance list and mint no
  path. The provenance layer adds *why* metadata only; it must not synthesize
  path semantics (Task 4 invariant, cross-phase invariant 3).
- **Affected consumers:** JSON payload (`field_provenance` dict grows). Excel
  and PDF do not render provenance today — no renderer changes needed.
  `value_state.resolve()` consumers unaffected because populated-field entries
  are reason/source-only (`value_state.py:225-233`: state absent → ladder
  continues → VALUE preserved).
- **Tests:** positive — manifest-range record carries provenance for all five
  fields; explanation helper agrees with `infer_dependency_type()` across the
  fixture corpus. Negative — no fabricated entries for genuinely absent fields;
  an ingest adapter's pre-existing entries never overwritten; permutation
  invariance inherited from Task 4's tests.
- **Compatibility:** additive payload keys only; no signature changes; SBM-04
  shared-reason vocabulary reused from `core/value_state.py`.
- **Task interactions:** reads Task 2's gate outcomes (mirror only), Task 3/4's
  join-stamped fields (echo only). No behavior change to classification or join.

## 4. W3 — Gemfile.lock direct/transitive classification

- **Root cause:** `gemfile_lock.py:66` stamps `"direct": indent <= 4`. In a
  real Gemfile.lock the `specs:` list is flat — every version-pinned gem
  (declared AND pulled-in) sits at 4-space indent; deeper lines are per-gem
  constraint specs, already skipped by the range guard (`:58`). The
  authoritative declared set is the `DEPENDENCIES` section, which the parser
  never reads.
- **Evidence (real trees):** railsgoat-main — 197 specs at 4-indent, all
  stamped `direct=True`, vs a DEPENDENCIES subset (line 494). Corpus
  `vulnerable/Gemfile.lock` — only `rails` declared, yet `actioncable` /
  `actionpack` (rails' own dependencies) stamped direct.
- **Mechanism of harm:** `infer_dependency_type()` branch 1
  (`dependency_intelligence.py:104-106`): `direct is True` → "Direct"
  unconditionally — the evidence gate is bypassed for every Gemfile.lock row.
- **Proposed design (parser-only):**
  1. Parse the `DEPENDENCIES` section: top-level header at column 0, entries
     at 2-space indent until the next section header (`PLATFORMS`,
     `BUNDLED WITH`, …). Entries are bare gem names (railsgoat verified);
     defensively strip a trailing `(constraint)` if present.
  2. Match resolved GEM-section specs to declared names (exact name; Bundler
     writes DEPENDENCIES names verbatim — **assumption**, validated by the
     fixture tests).
  3. Declared-and-resolved specs keep `direct=True`; all other resolved specs
     stamp `direct=False`. The gate then classifies them via
     `_has_transitive_evidence` lockfile-membership (Gemfile.lock is in
     `LOCKFILES`, `dependency_intelligence.py:43`) → Transitive with evidence,
     not Unknown.
  4. Ambiguity handling: a DEPENDENCIES entry matching no resolved spec is
     counted (`declared_not_resolved`), never invented as a row; platform
     variants of one declared name all match by name (consistent with Bundler
     semantics), disclosed; constraint lines remain skipped (existing guard).
  5. GIT/PATH/PLUGIN sections remain uncollected (pre-existing limitation,
     `gemfile_lock.py:46-47`) — disclosed in the commit, registered as a
     follow-up; NOT silently fixed here.
- **Effects on Task 2 gate and summaries:** gate untouched — W3 removes the
  evidence-inconsistent input (the RC-2 bypass vector). Ruby rows shift
  Direct→Transitive; both summaries shift consistently (single gate);
  SCA findings are version-based and unaffected.
- **Tests:** red-first — corpus `vulnerable/Gemfile.lock` fixture (rails
  direct; actioncable/actionpack transitive); reduced railsgoat-derived
  fixture; negative — declared-not-resolved counted not invented; constraint
  lines still skipped; both Ruby corpus ground-truth files re-verified (they
  assert SCA findings only — confirmed no direct-flag collision).
- **Compatibility:** Ruby-only KPI shift (Direct counts down, Transitive up),
  disclosed before/after per ground rules 2 and 7. No other ecosystem touched.
- **Acceptance:** corpus tests green; delta table (railsgoat + 2 corpus
  fixtures) in commit message; targeted + parity suites green.
- **Task interactions:** Task 2 gate input correction only; Task 3 quarantine
  and Task 4 join unaffected (Ruby rows carry no verified edges today — no
  Ruby extractor exists).

## 5. Test and acceptance strategy (all workstreams)

Red-first, one test file per workstream; suites:

| Gate | W1 | W2 | W3 |
|---|---|---|---|
| New workstream tests | ref resolution ×4 | provenance ×4 | classification ×4 |
| Existing targeted 250 | green | green | green |
| `test_cvss_cyclonedx` | green | n/a | n/a |
| Count parity render (5) | green | green | green |
| Full regression | failure-set diff = committed 27-failure baseline (compare identities, not counts) | same | same |
| Benchmark | NodeGoat dependencies[] diff = empty; scoped fixture 100% | NodeGoat + juice-shop provenance completeness check | railsgoat + corpus delta table |

## 6. Risks and backward compatibility

1. W1 changes ref values on scoped trees only; consumers keyed to raw form see
   no change on unscoped trees (NodeGoat byte-identical). Root synthetic
   component retained by default (change optional — approval point).
2. W2 payload growth (4 provenance entries per record); ingest adapters'
   entries authoritative; value_state contract honored via reason-only entries.
3. W3 Ruby KPI shift — disclosed, expected, no vulnerability-detection impact.
4. Cross-cutting: no gate/join/extractor signature changes anywhere in R1; all
   three workstreams are additive or input-correction only.

## 7. Recommended implementation order

**W1 → W3 → W2.** W1 is smallest and artifact-verifiable; W3 is parser-local
and must land before W2 so provenance is stamped once, on final
classifications; W2 is the widest surface and echoes the settled state.

## 8. Explicit approval requirements

Approval must cover, and be requested as, exactly:

1. W1 as revised in §2 (including the four endpoint classes; root mapping
   default = keep synthetic component).
2. W2 as revised in §3 (mirror-helper approach; reason-only entries for
   populated fields).
3. W3 as revised in §4 (GEM-section scope; GIT/PATH absence disclosed and
   registered as follow-up, not fixed).
4. Branch `fix/r1-identity-purl` off `dcc5146` in the P0_AUDIT worktree;
   three commits; no merge, no push; ground rules 2/7 disclosures in commit
   messages.
5. Corpus note for the duplicated NodeGoat lockfile (documentation only).

Anything beyond this list returns to review.
