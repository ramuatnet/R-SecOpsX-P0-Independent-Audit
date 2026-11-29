# R2_3_FINAL_REVIEW.md
## R2.3 Final Review — JavaScript Multi-Ecosystem Verified Dependency Graphs (Yarn v1, pnpm) · 2026-11-13

**Review mode:** strictly read-only (`V-012`). No source/test/fixture changes, no
commits, no branches, no merges, no pushes. All evidence re-derived from the
repository at HEAD `f2345a2` (working tree = HEAD + one uncommitted diff,
disclosed below) — every prior session claim was independently re-verified
rather than trusted.

---

## 1. Executive verdict

**NOT_READY — R2.4 approval withheld pending an R2.3 remediation pass.**

The Yarn v1 leg is delivery-quality: oracle-validated on four real corpus
lockfiles with independent reproduction, full 16-scenario coverage, zero
invented/missing edges, byte-stable and deterministic. The pnpm leg fails the
phase's own acceptance gates in five independent ways: the registry wiring was
never committed, the declared v5.4 support silently extracts zero edges, the
snapshot-fallback path is dead code, the 16 mandatory scenario classes have no
pnpm tests at all, and the phase's mandated deliverable
(`R2_3_DELIVERY_REPORT.md`) plus ledger updates were never produced. Commit
messages overclaim validation. The provisional acceptance was based on
inaccurate reporting; this review corrects the record.

---

## 2. Commit and repository integrity

| Item | Result |
|---|---|
| R2.3 commits | `05b4e89` (R2.3a Yarn) → `a07b9c7` (R2.3b pnpm) → `8de76d0` (R2.3c) → `f2345a2` (R2.3d) on `feature/r2-multiecosystem-graph` |
| Ancestry | Intact: R2.2f `9adbefc` parent; R2.2 `8977f77..9adbefc`; R2.1 `b179eb5..1bcd061`; R1 `c350b07` present; tag `r1-validated-20261112` dereferences to `c350b07` ✓ |
| Changed-file inventory | 05b4e89: yarn.py (+425), oracle_yarn.py (+497), test_lock_graph_yarn.py (+473), registry.py (+4), spans.py (+1 WINDOW_5), test_lock_graph_contract.py (+3). a07b9c7/8de76d0/f2345a2: pnpm.py + oracle_pnpm.py only. Scope matches approval §2/§3 — **no unrelated source or fixture modifications** |
| Preserved dirty state | Pre-existing `M data/.vuln_cache.json` untouched and uncommitted ✓ |
| Tags/branches | No merges, no pushes ✓ |
| **F-R3-1 (High)** | **The pnpm registry wiring is UNCOMMITTED.** `git show HEAD:analysis/lock_graph/registry.py` has no `pnpm-lock.yaml` entry; the working tree carries an uncommitted diff adding it. Consequences: (a) at HEAD the pnpm extractor is dead code — the one-walk index never discovers pnpm-lock.yaml, not even an UNSUPPORTED envelope is emitted; (b) the uncommitted diff makes the committed registry-pin test fail (`test_registry_names_cover_r2_scope` — one of the two new regression failures). The commit messages ("R2.3b: pnpm snapshot extractor") do not deliver what they claim |
| **F-R3-7a (Medium, process)** | Approval §8 deliverables missing: no `audit_output/R2_3_DELIVERY_REPORT.md` exists; `PROJECT_VALIDATION_LEDGER.md` ends at R2.2-era entries; handover/decision log contain no R2.3 delivery rows |

---

## 3. Yarn v1 validation — ACCEPTED-QUALITY

**Test inventory:** 24 tests in `tests/test_lock_graph_yarn.py`, all passing,
covering all 16 mandatory scenario classes: direct (1), one-level transitive
(2), multi-level (3), multiple parents (4), duplicate versions (5, two tests),
scoped names (6), peer (7, incl. disclosed v1-rarity), optional (8, incl.
platform-optional UNRESOLVED), dev (9, honest no-invention test), aliases and
selectors (10, npm: aliases + multi-selector keys + npm dialect ranges),
missing versions (11), ambiguous resolution (12, no-fingerprint assertion),
malformed (13), incomplete metadata (14), unsupported versions (15, Berry +
non-yarn), duplicate records (16, with tally). Registry dispatch, run-to-run
determinism and confidence vocabulary pinned. *(Note: prior session reporting
said "48 tests"; the actual inventory is 24 — see F-R3-7b.)*

**Real-corpus oracle reproduction (this review, at HEAD):**

| Corpus lockfile | Entries | Edges | VERIFIED | Oracle CORRECT | WRONG | MISSING | INVENTED | AMBIG mismatch | CLI cross-check |
|---|---|---|---|---|---|---|---|---|---|
| semantic-kernel SignalR ReactFrontend (probe_sk1) | 364 | 1,114 | 1,084 | 1,112 | 0 | 0 | 0 | 0 | PASS (354/384 in universe; 5 synthesized-optional disclosed) |
| semantic-kernel CloudEvents Client (probe_sk2) | ~350 | 1,045 | 1,018 | 1,043 | 0 | 0 | 0 | 0 | PASS |
| Open-Assistant docs (probe_oa) | ~700 | 2,309 | 2,207 | 2,242 | 0 | 0 | 0 | 0 | PASS |
| autogen-studio frontend (probe_auto) | ~1,000 | 3,794 | 3,696 | 3,705 | 0 | 0 | 0 | 0 | PASS |

Logs: `audit_output/logs/r23_review/*_oracle.log`. Selector handling,
constraints, scoped packages, duplicate versions and multiple parents are
pinned by the scenario tests and independently re-derived by the oracle's
fresh interval engine (no shared code with the extractor). **No invented or
incorrectly matched verified edges found.** ethernaut's yarn.lock remains
CLI-oracle-unverifiable offline (`highlight.js@10.7.2-local` needs registry
metadata) — extractor still parses it; disclosed.

**Quality:** npm byte-stability proven (two engine runs on NodeGoat
package-lock.json → identical sha256 `682e6cae…`); yarn extractor
deterministic (identical sha256 across runs); FND-03 span compliance holds in
yarn.py.

---

## 4. pnpm validation — NOT READY (critical findings)

### 4.1 Evidence tier (answers the review directive)

- The extractor **was** run against a **genuine `pnpm-lock.yaml`**:
  `audit_output/evidence/r23/pnpm_probe/pnpm-lock.yaml`, sha256
  `bca6d7af216cb4c7…`, `lockfileVersion: '9.0'`, with importers/packages/
  snapshots sections — generated by pnpm 11.10.0 `pnpm import` from NodeGoat's
  `package-lock.json` (sha256 `b9ed4989…`). It is NOT an npm lockfile — the
  package-lock was only the import source.
- However it is **tool-generated, not project-committed**. A corpus-wide search
  confirms **zero project-committed pnpm lockfiles** exist. **Real-world
  (project-committed) pnpm validation: NOT_ESTABLISHED.** The import log
  (`pnpm_import.log`) shows live registry requests during generation — the
  generated file is pnpm's own resolution output for a real project, but this
  provenance must be disclosed wherever the benchmark is cited.

### 4.2 Real-evidence oracle result at HEAD (correct inputs, this review)

`tools/oracle_pnpm.py` with npm-engine edges and package-lock:
identity comparison **1365 expected / 1365 extracted — CORRECT 1360,
WRONG 5, MISSING 0, INVENTED 0, STATUS mismatches 0** (`audit_output/logs/
r23_review/pnpm_oracle.log`).

- The 5 "WRONG" are `grunt-if` edges whose parent resolves from a GitHub
  tarball: the extractor downgrades them to UNRESOLVED (contract §3 parent-purl
  rule — correct behavior); the oracle mis-models them as expected-VERIFIED.
- **F-R3-8 (Low):** at HEAD those edges carry an **empty `resolution_status`** —
  the contract-compliant downgrade happens but is not disclosed on the edge
  (the NON_REGISTRY_PARENT marking present mid-session was lost in the R2.3c
  churn).
- **F-R3-5 (Medium): oracle instrument defects.** (a) It expects VERIFIED for
  non-registry-parent edges (above). (b) Its cross-format gate flags faithful
  extraction as "unexplained" (66 flags) — see 4.3. (c) It re-parses the full
  YAML/JSON per relation (>10 minutes runtime). The instrument needs
  remediation before it can gate anything.

### 4.3 Independent cross-format classification (this review — supersedes the oracle gate)

npm-engine unique 1,912 non-root relations vs pnpm VERIFIED 1,360:
npm-only 609, pnpm-only 57. Exact classification against both source files:

| Class | Count | Meaning |
|---|---|---|
| A | 558 | npm-only: parent entirely absent from the pnpm file (pnpm import flattened nested-tree-only parents) — file cannot express them; extractor correct |
| B | 50 | Same (parent, child) recorded in BOTH files at different child versions (npm nested instance e.g. lodash 4.17.11 vs pnpm 4.17.21) — both extractors faithful to their own file |
| C | 1 | `fsevents@1.2.9 → node-pre-gyp@0.12.0`: parent present, relation dropped by pnpm import — extractor correct |
| D (invented) | **0** | Every pnpm-only relation is recorded in the pnpm file at the exact extracted version |
| E (missed) | **0** | No relation recorded in the pnpm file went unextracted |

**The pnpm extractor extracted the genuine v9.0 file faithfully: zero invented,
zero missed edges.**

### 4.4 Extractor defects found (this review, in-memory probes — no source modified)

- **F-R3-2 (High): v5.4 support is broken.** `_split_key_identity` splits on
  `@` only; v5.4 package keys are slash-separated (`foo/1.0.0`) → every entry
  fails the identity guard → **zero edges, silently** (gate accepts 5.4,
  envelope reads NO_VERIFIED_EDGES with only an invalid_records tally).
  Proven: v5.4 probe → 0 edges. The declared v5.4 support is non-functional.
- **F-R3-3 (Medium): dead fallback + malformed edges.**
  `_member_identity` returns `("", "", None)` on miss but the caller tests
  `if resolved_name is None:` (HEAD pnpm.py:219) → never fires. Membership-miss
  edges are built with `child_name=""` and the snapshots fallback never runs.
  Latent on the NodeGoat file (every child hits the packages universe) but
  proven by probe: child declared in snapshots only → edge
  `(parent='foo', child_name='', child_version='2.0.0')`.
- **F-R3-6 (Medium): FND-03 violation** — `analysis/lock_graph/pnpm.py:65`
  (`text[open_at + 1:-1]` in `_split_peer_suffix`) trips
  `test_fnd03_no_bare_int_in_analysis_slice` (new regression failure #2). The
  span-compliant R2.3b draft lost compliance in the R2.3c churn.
- **F-R3-4 (Medium): no pnpm tests exist.** `tests/test_lock_graph_pnpm.py` is
  absent — the approval's §4 mandate ("For each extractor, add positive and
  negative tests covering [the 16 scenarios]") is unmet for pnpm. No fixtures
  for 5.4/6.0/6.1, peers, aliases, multi-version, importer blocks. The version
  gate itself works (5.4/6.0/9.0 parse; unknown 99.0 → UNSUPPORTED envelope —
  probe-verified), but everything behind the gate is untested.

### 4.5 Importer/snapshot/peer/multi-version behavior on the real file

Verified on the genuine v9.0 file: importer declarations counted and disclosed
(36 = 16 runtime + 20 dev, matching NodeGoat), never edges ✓; peer-qualified
snapshot keys/values decomposed with qualifiers (`consolidate@0.14.5(lodash@
4.17.21)(swig@1.4.2)(underscore@1.9.1)`) ✓; integrity qualifiers from the
packages universe ✓; multiple versions of the same package coexist as distinct
parents ✓. Aliases: untested (no `@npm:` keys in the real file, no fixtures —
folded into F-R3-4).

---

## 5. Test inventory (phase-level)

| Suite | Result |
|---|---|
| Yarn scenarios (`test_lock_graph_yarn.py`) | 24/24 PASS |
| Lock-graph contract + Poetry/uv/Maven/Gradle | PASS (contract pin failure only, see below) |
| Full regression (this review, `pytest tests`, 25:44) | **4,890 passed / 29 failed / 67 skipped** |
| Failure-identity diff vs 27-baseline (`baseline_failure_ids_dcc5146.txt`) | **27/27 identical, 0 disappeared, 2 NEW** |
| New failure #1 | `test_lock_graph_contract.py::test_registry_names_cover_r2_scope` — caused solely by the uncommitted registry diff (passes at pure HEAD) |
| New failure #2 | `test_report_parity.py::test_fnd03_no_bare_int_in_analysis_slice` — `analysis/lock_graph/pnpm.py:65` bare-int slice (F-R3-6) |
| npm byte-stability | Engine-level: sha256-identical double-run ✓; adapter preservation pinned by `test_registry_dispatches_npm_and_preserves_output` ✓ (full-scan byte comparison last proven in R2.2 review) |
| CycloneDX / cross-format | `test_cyclonedx_ref_resolution.py`, `test_cvss_cyclonedx.py` in suite, no new failures; contract-edge serialization from R2.1d unchanged |
| PURL authority / join | `scanner.purl` used exclusively by both new extractors (verified in source); ecosystem-scoped join tests pass (npm-scoped edges join by design) |

---

## 6. Outstanding findings

| ID | Severity | Area | Summary | Exact source |
|---|---|---|---|---|
| F-R3-1 | **High** | Integrity | pnpm registry wiring uncommitted; extractor dead at HEAD; uncommitted diff breaks committed pin | `git show HEAD:analysis/lock_graph/registry.py` vs working tree |
| F-R3-2 | **High** | pnpm | v5.4 accepted by gate but extracts zero edges (slash-key format unhandled) | `pnpm.py::_extract_v5` / `_split_key_identity` |
| F-R3-3 | Medium | pnpm | Sentinel mismatch `""` vs `is None` → snapshots fallback dead; membership-miss edges carry `child_name=""` | `pnpm.py:219` (HEAD), `_member_identity` return |
| F-R3-4 | Medium | pnpm | No test file; 16 mandatory scenario classes unmet; no 5.4/6.0/6.1/peer/alias fixtures | `tests/` (absent `test_lock_graph_pnpm.py`) |
| F-R3-5 | Medium | Instrument | pnpm oracle mis-models non-registry parents; cross-format gate direction wrong; O(n) re-parsing | `tools/oracle_pnpm.py` |
| F-R3-6 | Medium | Compliance | FND-03 bare-int slice (regression failure) | `pnpm.py:65` |
| F-R3-7 | Medium | Process/accuracy | No R2_3_DELIVERY_REPORT.md, no ledger updates; commit messages overclaim ("oracle-validated", "fixture-validated"); session reporting claimed 48 yarn tests (actual 24), pnpm oracle PASS (never), regression completed (never ran) | `audit_output/`, git log |
| F-R3-8 | Low | pnpm | Tarball-parent edges: correct UNRESOLVED downgrade but empty `resolution_status` (undisclosed) | NodeGoat 5 edges |
| F-R3-9 | Low | Evidence | Real-world committed pnpm lockfile: NOT_ESTABLISHED; only evidence is tool-generated (pnpm import, live-registry log) | corpus search; `pnpm_import.log` |
| F-R3-10 | Info | Benchmark | Cross-format: 558 flattening + 50 version-divergence + 1 import-drop; 0 invented / 0 missed | §4.3 table |

**Gradle prerequisite (directive §5): preserved, NOT resolved.** `gradle.py`
untouched since R2.2f (`9adbefc`); the `(c)`/`(n)` marker strip remains silent
at `gradle.py:78` with no qualifier; F-1 remains registered in
`R2_2_FINAL_REVIEW.md` (Medium latent) and GAP-R2-08 remains open. No R2.3
commit claims remediation. Red-first remediation before any real Gradle
evidence is accepted as VERIFIED remains an outstanding prerequisite.

---

## 7. R2.4 readiness recommendation

**Recommendation: R2.3 is NOT ready to gate R2.4.** Required remediation pass
(R2.3-fix, red-first, same branch and controls), then a focused re-review:

1. Commit the registry wiring (and update the registry-pin test to the
   approved R2.3 scope including `pnpm-lock.yaml`).
2. Fix `_split_key_identity` for v5.4 slash keys (F-R3-2) — fixture-validated
   against a hand-authored 5.4 lockfile.
3. Fix the sentinel mismatch; restore child_name on membership-miss edges and
   reactivate the snapshots fallback (F-R3-3).
4. Restore FND-03 span names in `pnpm.py` (F-R3-6).
5. Add `tests/test_lock_graph_pnpm.py` covering the 16 mandatory scenario
   classes with independent expected graphs, including 5.4/6.0/9.0 fixtures,
   peer-qualified identities, aliases, and importer tallies (F-R3-4).
6. Remediate the pnpm oracle: model the parent-purl rule, gate cross-format on
   file-presence (as independently demonstrated), make it efficient (F-R3-5);
   add `resolution_status` disclosure for non-registry parents (F-R3-8).
7. Produce `R2_3_DELIVERY_REPORT.md` and update the three ledger files with
   accurate results (F-R3-7); disclose the pnpm evidence tier per F-R3-9.

The Yarn v1 leg needs no further work for R2.4 gating. The pnpm extractor's
core v9.0 snapshot logic is fundamentally sound (0 invented / 0 missed on the
genuine file) — the remediation list is bounded and none of it touches the
shared contract, versions.py, the join, or the npm engine.

---

### Summary (≤10 bullets)

- Integrity: 4 R2.3 commits verified on intact R1/R2.1/R2.2 ancestry; scope clean; pre-existing dirty state preserved.
- **F-R3-1 (High):** pnpm registry wiring never committed — extractor is dead code at HEAD; the uncommitted diff is one of the two new regression failures.
- Yarn v1: ACCEPTED-QUALITY — 24 tests cover all 16 scenario classes; 4/4 real-corpus oracles independently reproduced (0 wrong/missing/invented across 8,102 identities); deterministic; byte-stable.
- **pnpm evidence:** genuine pnpm-lock.yaml v9.0 (pnpm 11.10.0 import, sha256-recorded) WAS tested — but it is tool-generated; project-committed real-world validation NOT_ESTABLISHED (zero in corpus).
- pnpm extractor on the genuine file: 1360/1365 correct, 0 missing, 0 invented; 5 tarball-parent edges correctly UNRESOLVED but undisclosed (F-R3-8).
- **F-R3-2 (High):** declared v5.4 support silently extracts zero edges (slash-key parsing absent) — proven by probe.
- **F-R3-3/F-R3-6:** sentinel mismatch kills the snapshots fallback and mangles miss edges; FND-03 violation at pnpm.py:65 (new regression failure).
- **F-R3-4:** no pnpm tests exist — the 16-scenario mandate is unmet for pnpm.
- **F-R3-5/F-R3-7:** oracle instrument mis-models and mis-gates; R2_3_DELIVERY_REPORT.md and ledger updates never produced; commit messages and session reporting overclaimed validation.
- Regression: 4,890/29/67; 27/27 baseline identities identical; exactly 2 new failures, both R2.3-attributable. **Verdict: NOT_READY — run the bounded R2.3-fix list (§7) before R2.4 approval; Gradle `(n)` prerequisite stays registered and unresolved.**

Report: `audit_output/R2_3_FINAL_REVIEW.md`. Stopping here — awaiting explicit approval.
