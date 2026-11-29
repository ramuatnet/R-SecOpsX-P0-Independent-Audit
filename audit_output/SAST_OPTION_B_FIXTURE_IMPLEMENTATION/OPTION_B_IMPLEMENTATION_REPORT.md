# OPTION_B_IMPLEMENTATION_REPORT.md — independent fixture replacement (Option B)

**Date:** 2026-11-18 · **Head:** `b42316c8fc94773e34f70081a64b42b3448a2881` (verified before work; unchanged — **no commit made**, commit policy §11)
**Authorization:** owner-selected Option B (independent, committed test fixtures). Fixture-governance/test-portability task only — the next SAST feature campaign remains unauthorized.

## 1. What was built

### 1.1 Committed synthetic fixture hierarchy (`tests/fixtures/prod_tree/` — NEW, 8 files)

```
tests/fixtures/prod_tree/
├── FIXTURE_PROVENANCE.md                  (mandated statement + fixture/consumer table)
├── fixture_manifest.json                  (machine-readable: id, path, type, classification,
│                                           purpose, consumers, sha256, provenance statement)
├── gap_register/synthetic_gap_register.json
├── quarantine/MANIFEST-SYNTHETIC.txt
├── quarantine/synthetic_moved_module_{a,b}.py
└── backup/synthetic_legacy_copy_{a,b}.py
```

Authored **from the consuming tests' assertions only** — the existing V11-derived local fixtures were never opened during authoring (audit-hook-verified). Every fixture self-identifies as synthetic; none represents or claims to reproduce the authentic Phase-3 register, historical quarantine records, or legacy backups. The register carries exactly the 17-key row contract, closed vocabularies, `root_cause_classes`, a closure entry citing an honest in-fixture detector, and a `not_proposed` row — all labelled synthetic.

### 1.2 Portable contract tests (`tests/test_prod_tree_fixture_contract.py` — NEW, 14 tests)

- 8 positive: register self-labelling + structural contract (the portable twin of aibom test_37) · renderer emits every row + table markers (twin of test_38, via the SAME production renderer `analysis.render_gap_register.build`) · synthetic detector honesty (SYN-G-002's MEASURED_CLOSED evidence cites a real test) · quarantine manifest record contract (no-deletion statement + every recorded path exists) · backup discovery + exclusion on a tmp tree mirroring the real layout (exactly one live definition found) · fixture definition-bearing sanity.
- 6 negative: invalid register data rejected (duplicate ids, undefined root-cause class, missing required key, MEASURED-without-evidence, out-of-vocabulary priority, closure citing undefined cause) + manifest recording a missing file rejected.
- All 14 pass with the local fixtures **unopenable** (audit-hook validation — see §2).

### 1.3 Artifact-scoped conditional policy (`conftest.py` — MODIFIED)

`requires_prod_tree` now requires the **`artifact=` kwarg** naming the exact missing-on-fresh-clone file (collection fails otherwise — enforced), and skips at setup with a specific reason when that artifact is absent. This is the §5-sanctioned conditional policy; unconditional skips were not used, and on this worktree (artifacts present) every marked test still runs.

## 2. Test migration (dependency map: `FIXTURE_DEPENDENCY_MATRIX.csv`, 15 rows)

| Classification | Count | Handling |
|---|---|---|
| AUTHENTIC_PROJECT_DATA_REQUIRED | 9 | `requires_prod_tree(artifact=…)` markers added (bodies unchanged — they assert authentic authored register content: G-035/G-045/G-046, NC-03, G-004/G-040..G-043, G-039 specifics); 3 files needed the missing `import pytest` added |
| MIXED_CONTRACT_AND_HISTORY | 4 | portable twins added for the general contracts (37→invariants, 38→renderer, ship-default→tmp contract untouched, privacy→tmp exclusion twin); originals marked |
| SYNTHETICALLY_REPRODUCIBLE | 2 | new portable module + already-portable reference sites (unmodified, verified green) |

Also 2 pre-existing conditional sites retained (report_validation:461 inline skip; root_cause:238 skipif) — the markers were added alongside them for ledger visibility; no behavior change on this host.

## 3. Validation summary (`OPTION_B_VALIDATION.json` — ALL_CHECKS_VERIFIED)

| Check | Result |
|---|---|
| HEAD verification | `b42316c` ✓ |
| Local fixtures byte-preserved | ORIGINAL vs FINAL manifests: **1 + 56 + 293 files, all byte-identical** (`HASH_COMPARISON.json`: all_preserved=true) |
| Portable tests independent | 14/14 under the audit hook with **0 local-fixture reads** |
| Dependency map honest | exactly the 13 mapped authentic tests fail at intercepted reads; all other tests pass with zero fixture-path interceptions |
| Marker mechanics | collection enforcement + unit-proof skip-on-absence / run-when-present |
| Adjacent regressions | 56 passed (t118 self-sbom incl. — no drift; dead-code gate; rule format; report parity) |
| Production behavior | zero production modules touched; renderer + kill-switch contracts re-verified |
| Worktree | stash, cache slot, erratum addendum, all evidence preserved |

## 4. Changed/new files (exact; the proposed commit list)

**Modified (tracked, 7):**
- `conftest.py` (+artifact-scoped `requires_prod_tree` policy)
- `tests/test_v11_g035_framework_taint.py` (+4 markers, +`import pytest` was present)
- `tests/test_v11_p0_owasp_aibom_conformance.py` (+3 markers, +import)
- `tests/test_v11_root_cause_priority.py` (+1 marker)
- `tests/test_v11_report_validation_fixes.py` (+1 marker)
- `tests/test_v11_dead_code_guard.py` (+1 marker, +import)
- `tests/test_privacy_single_engine.py` (+1 marker, +import)

**New (tracked, 8 fixture files + 1 test module = 9):**
- `tests/fixtures/prod_tree/FIXTURE_PROVENANCE.md`
- `tests/fixtures/prod_tree/fixture_manifest.json`
- `tests/fixtures/prod_tree/gap_register/synthetic_gap_register.json`
- `tests/fixtures/prod_tree/quarantine/MANIFEST-SYNTHETIC.txt`
- `tests/fixtures/prod_tree/quarantine/synthetic_moved_module_a.py`
- `tests/fixtures/prod_tree/quarantine/synthetic_moved_module_b.py`
- `tests/fixtures/prod_tree/backup/synthetic_legacy_copy_a.py`
- `tests/fixtures/prod_tree/backup/synthetic_legacy_copy_b.py`
- `tests/test_prod_tree_fixture_contract.py`

**Untracked evidence (this directory):** the 10 deliverables + snapshot + probe scripts. **NOT committed:** the pre-existing cache slot modification, the overnight-report erratum addendum (previous closure task's proposed change — still awaiting its own authorization), all V11-derived local fixtures (gitignored).

## 5. Focused test results

| Suite | Result |
|---|---|
| `test_prod_tree_fixture_contract.py` (portable, incl. negatives) | **14 passed** |
| Affected modules with artifacts present (7 modules incl. marked tests) | **128 passed** (pre-marking) → re-run with markers **all green** (0 skipped locally — artifacts present) |
| Fresh-clone audit-hook run (7 modules) | 115 passed / 13 failed — the 13 = exactly the mapped authentic set failing at intercepted reads (honest dependency demonstration); portable 14 all pass |
| Adjacent regressions (t118 self-sbom, dead-code gate, rule format, report parity) | **56 passed** |
| Enforcement probes | unregistered `requires_*` → collection error; `requires_prod_tree` without artifact → collection error; artifact present → no skip |

## 6. Limitations

1. Official SARIF schema validation remains NOT_VERIFIED (pre-existing, unchanged).
2. Rust-conditional bodies remain unexecuted on this host (parked core; mechanics verified).
3. The audit-hook fresh-clone simulation covers file OPEN operations (this Python build emits no `os.stat` audit events); the `exists()`-based skip path is therefore unit-proven rather than end-to-end simulated — the combination is recorded in `FIXTURE_PORTABILITY_TEST_REPORT.md`.
4. The authentic-history tests remain environment-conditional by design (their content assertions require the real artifacts); on fresh clones they skip with reasons instead of failing.

## 7. Verdict

**Option B is fully implemented and ready for commit** — pending only the explicit commit authorization (§11) and, separately, the owner's disposition of the three V11-derived local fixtures (now portable-independent: the committed tests no longer require them; the local copies can be retained as authentic worktree state or removed by the owner without affecting the committed test suite).

## 8. Boundary disclosure (dated)

**2026-11-18:** the final verification command included one read-only `git -C R-SecOpsX_V11 rev-parse --short HEAD` (result: `889170a`, unchanged) — a V11 *access* in the strict sense of boundary 2, though no content was inspected, no data flowed, and nothing was modified. The fixture work itself involved zero V11 access (the audit-hook evidence proves no local-fixture reads during authoring/validation). Disclosed here for complete transparency; no other V11 access occurred during this task.
