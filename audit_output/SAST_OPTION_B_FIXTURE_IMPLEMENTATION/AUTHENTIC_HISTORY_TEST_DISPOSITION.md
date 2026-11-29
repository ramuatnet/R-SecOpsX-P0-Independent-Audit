# AUTHENTIC_HISTORY_TEST_DISPOSITION.md — Option B §5 classification record

Full per-test table: `FIXTURE_DEPENDENCY_MATRIX.csv` (15 rows). This document records the §5 classification rationale and the honesty guarantees.

## 1. Classification summary

| Class | Count | Tests |
|---|---|---|
| AUTHENTIC_PROJECT_DATA_REQUIRED | 9 | g035 ×4 (specific G-035/G-045/G-046 content, NC-03 scoping decision, closure-ledger root-cause names), aibom test_39/40/41 (specific P0 closure rows G-004/G-040..G-043, residual G-039 specifics incl. the nomic-embed-text implementation note), root_cause real-ranking (explicitly real-data by design) |
| MIXED_CONTRACT_AND_HISTORY | 4 | aibom test_37 (structural invariants over authentic rows), test_38 (renderer emission over authentic rows), ship_gap_register default-source (production default path + portable tmp-source contract), privacy backup exclusion (real legacy copies + portable exclusion mechanism) |
| SYNTHETICALLY_REPRODUCIBLE | 2 | the new portable contract module (14 tests) + already-portable reference-site tests (unmodified, verified green) |

## 2. Why the AUTHENTIC tests were NOT synthesized

They assert **specific authored project facts**: that gap G-035 is closed with the five named root causes; that G-040..G-043 are MEASURED_CLOSED with test-backed evidence; that the residual G-039 is registered with specific implementation notes; that a real scoping decision (os.getenv / NC-03) is recorded with its measurement. A synthetic register containing those rows would **fabricate project history** — exactly what plan §3.1 prohibits ("Do not invent historical events, actual remediation records, or real project findings"). The register is authored project data; its content assertions are only honest against the authentic artifact.

## 3. How authenticity is preserved honestly

1. The authentic tests are **unchanged in body** (no assertion deleted or relaxed); each carries `@pytest.mark.requires_prod_tree(artifact="<exact artifact>")` naming the precise missing-on-fresh-clone artifact, with the reason rendered verbatim in the skip message.
2. On **this worktree** the artifacts exist → every marked test still RUNS and PASSES (verified: 128/128 across the affected modules post-marking — zero behavior change locally, zero vacuous passes).
3. On a **fresh clone** they skip with the specific artifact reason (mechanics unit-proven: `Path.exists → False` ⇒ `pytest.skip("requires the authentic production-tree artifact 'reports/gap_register.json'…")`; enforcement fails collection on any `requires_prod_tree` use without `artifact=`).
4. The general CONTRACTS those tests encode are preserved as **portable twins** in `tests/test_prod_tree_fixture_contract.py` (structural invariants + renderer + closure citations + manifest record + backup exclusion), so no contract coverage is lost — only the authentic-DATA assertions remain environment-conditional.

## 4. MIXED splits (both halves meaningful)

- **aibom test_37** → portable twin applies the identical invariant set (key set, vocabularies, ordering, cause membership, MEASURED⇒evidence) to the synthetic register, PLUS six negative tests proving the invariants reject invalid data (duplicates, undefined cause, missing key, empty evidence on MEASURED, out-of-vocabulary priority, closure citing undefined cause). The original authentic test remains, marked.
- **aibom test_38** → portable twin renders the synthetic register through the SAME production renderer (`analysis.render_gap_register.build`) and asserts every row emitted + both table markers. Original marked.
- **ship-default** → the portable half (tmp-source contract, ok=False on missing source) already existed and is untouched; the default-source half is marked authentic.
- **privacy backup** → portable twin proves the exclusion mechanism on a tmp tree with the synthetic copies (exactly one live definition found; backup copies definition-bearing and excluded); the authentic half (real legacy copies exist in the real backup/) is marked.

## 5. Honesty guarantees

- No synthetic file claims historical authenticity: every fixture self-identifies ("SYNTHETIC TEST FIXTURE", "not the authentic…"), and `FIXTURE_PROVENANCE.md` carries the mandated statement.
- No V11 content was used as source material — fixtures were authored from the tests' assertions only (the local V11-derived fixtures were never opened during authoring; enforced by the audit-hook validation, which also proves the portable tests never read them).
- No vacuous passes: the negative tests prove the invariant checks actually reject invalid data; the exclusion test proves the synthetic copies are definition-bearing (the exclusion does real work); the detector-citation test is a real test.
