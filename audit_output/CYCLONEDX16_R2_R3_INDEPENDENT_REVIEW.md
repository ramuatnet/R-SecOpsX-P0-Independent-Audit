# CYCLONEDX16_R2_R3_INDEPENDENT_REVIEW.md

**Independent, evidence-driven, READ-ONLY review of the F-CDX16-R2/R3 test-quality remediation · 2026-11-17**
**Commit under review:** `74c451578b2ed8000f9ee83c11d2194358406f05` (parent `d695aa2732cb3ccc28991c335635a22e88ab6316`) on `feature/r2-multiecosystem-graph`
**Evidence:** `audit_output/cyclonedx16_r2_r3_independent_review/` (all probes run in a review-only worktree at `74c4515`, removed after use)

---

## 1. Preflight state — PASS

Branch `feature/r2-multiecosystem-graph` @ `74c451578b2ed8000f9ee83c11d2194358406f05`, parent
`d695aa2732cb3ccc28991c335635a22e88ab6316` (exact); commit changes exactly one file
(`M tests/test_cyclonedx16_offline_schema.py`); `git status --porcelain=v2` = the recorded
dirty set (`M data/.vuln_cache.json` + 6 untracked); stash 1 (Task-3 era, untouched); cache
`c494b680ecd322806d7f3efe0bc06122c2202bf55eefaef360b282e659ec794d` (matches the remediation
report's disclosed post-refresh value); remotes 24 (unfetched); ledgers D-040/D-041 and
V-033/V-034 present (latest = D-041 / V-034); V11 `889170a` untouched; remediation report +
evidence present; deliverable paths free. No preflight discrepancy.

## 2. Commit identity and exact diff — PASS

`git diff d695aa2..74c4515`: **1 file, 148 insertions, 0 deletions** — pure additions; no
existing assertion weakened or removed (numstat 148/0); no production, schema, pin, manifest
or `.gitattributes` path in the diff; added lines contain no broad exception swallowing. All
new helpers/tests are scoped to the test module; temporary fixtures use pytest `tmp_path`
(self-cleaning) with manifest copies confined to tmp.

### Assertion-to-finding map

| Assertion(s) | Finding | What it proves |
|---|---|---|
| `_external_refs(loaded["schema"]) == EXTERNAL_REFS` | R2 (inventory) | schema's external refs are exactly the two expected targets — missing/changed targets fail |
| `set(loaded["resources"]) == RESOURCE_IDS` | R2 (mapping) | loader maps both refs to their intended local resources |
| spdx/URI-jsf docs `valid is True`, `errors == []` | R2 (positive resolution) | real loader+validator dereferences both refs (unreachable otherwise — see sabotage) |
| strengthened `test_external_refs_resolve_offline`: no `Unresolvable` + `is not valid under any of the given schemas` present | R2 (error-source discrimination) | error originates in vendored-schema evaluation, not reference lookup |
| `test_unresolved_external_ref_fails_explicitly`: retarget → `valid is False` + target named | R2 (negative resolution) | unresolvable target fails explicitly; silent skip would return True and fail the test |
| `pytest.raises(RuntimeError)` + `schema identity failure` + both identity strings | R3 | production `$id` check rejects; hash gate passes first (identity — not integrity — message); explicit no-skip shape via public path |

## 3. R2 technical review — PASS

- **A. Inventory:** extracted from the **actual schema content** at runtime (`_external_refs`
  walks the loaded bom schema) — not a hardcoded echo; set equality detects missing refs,
  unexpected refs and changed targets.
- **B. Positive resolution:** both positives go through the real `_cyclonedx_schema_check`
  (no monkeypatching of the behavior under test); resource registration alone cannot satisfy
  them (P3: a silently-skipping resolver yields `True` for everything, but the negative tests
  catch that — see D); schema-evaluation errors are distinguished from resolution failures by
  the error-source assertions; URI-form jsf signature deliberately avoids the known `oneOf`
  quirk (F-CDX16-R6).
- **C. Negative resolution:** `nonexistent.schema.json` retarget on a tmp copy (manifest hash
  updated so the SHA-256 gate passes and resolution is the failing authority); asserts
  `valid is False` + the target name in errors — cannot pass via swallowed exceptions or empty
  results.
- **D. Sabotage probes (review copy only, restored after each):**
  - **S1 (remove spdx resource)** → `test_external_ref_inventory_and_local_resolution`
    **FAILED** (resource-set assertion) — `S1_missing_resource.txt`. The strengthened
    jsf-scoped test passed (its doc exercises only the jsf ref — correct scoping; spdx-side
    coverage lives in the inventory + positive tests).
  - **S2/S3 (silently-skipping resolver: resolution exceptions swallowed to `valid=True`)** →
    `test_unresolved_external_ref_fails_explicitly` **FAILED** — `S3_silent_skip.txt`. The
    strengthened test passed under S3 because its malformed doc fails at the ValidationError
    level (correct, unchanged behavior); under a **failing** resolver it fails instead (Red A
    below). Layered coverage: failing resolver → all three R2 tests; missing resource →
    inventory test; silent skip → unresolved-target test.
  - **S5 restore** → full module **12 passed / 0 failed / 0 skipped**, review copy clean.
- **Guard-effectiveness proof (P1):** under `_NetworkGuard` a real `requests.get` raises
  `ConnectionError` **and** is counted (`attempts=['get']`, `GUARD_EFFECTIVE=True`) — the
  zero-attempt claims are not vacuous.

## 4. R3 technical review — PASS

1. Real loader invoked through its public entry point (`_load_vendored_schema_16` +
   `_cyclonedx_schema_check`) — no monkeypatching of the identity check.
2. Schema mutation confined to `tmp_path` copies.
3. Manifest/hash update confined to the same tmp copy; production pins/manifest untouched.
4. Integrity gate provably executes first: the asserted error is `schema identity failure`
   (a hash-gate failure would say `schema integrity failure`) — the message assertion
   discriminates the rejecting authority.
5. Wrong `$id` rejected by the actual identity check (confirmed message contains both the
   tampered and canonical identities).
6. Expected exception type and both values asserted.
7. No fallback/substitution/silent acceptance can pass: acceptance → `DID NOT RAISE` → red.
8. Independent accepting-loader variant (review copy only): `test_wrong_schema_id_is_
   rejected_by_loader` **FAILED** (`R3_accepting_variant.txt`) — reproduced. Restore →
   module 12/0/0.

## 5. Error-message brittleness assessment

`is not valid under any of the given schemas` (jsonschema `oneOf` wording): **acceptable**.
- It is **not the sole resolution proof** — the load-bearing resolution evidence is the
  positive-verdict pair and the inventory/mapping assertions, which are message-independent.
- It adds resolution-vs-evaluation discrimination for the malformed-doc case, paired with the
  `Unresolvable`-absence assertion (the actual resolution-failure marker).
- jsonschema is pinned at 4.26.0 in this project environment and the wording has been stable
  across 4.x; a change would break one assertion in one test file (test-only fix).
- **Recommendation (non-mandatory, test-only follow-up):** prefer structured discrimination
  (e.g., inspect `ValidationError.json_path`/`absolute_path` or assert the error context
  references the signature branch) if the suite is ever migrated across jsonschema majors.
  Current assertion stands as acceptable.

## 6. Red-first evidence classification

| Claim | Classification |
|---|---|
| Old R2 assertions passed under unresolved-ref sabotage despite zero resolution | **INDEPENDENTLY_REPRODUCED** (P2: sabotage output `False, ['Unresolvable: …']`; old set evaluates PASS) |
| Three new R2 tests failed under failing-resolver sabotage | **INDEPENDENTLY_REPRODUCED** (exact empty-resources variant: 3 failed — `redA_reproduction.txt`; plus S1/S3 per-sabotage variants) |
| R3 test failed `DID NOT RAISE` against an accepting-loader variant | **INDEPENDENTLY_REPRODUCED** (`R3_accepting_variant.txt`) |
| Restoring the real loader produced 12 passing tests | **INDEPENDENTLY_REPRODUCED** (`module_restored.txt`; re-verified after every sabotage restore) |

Historical remediation-era logs (`cyclonedx16_r2_r3_test_remediation/redA/redB/…`) corroborate
but are not themselves counted as reproduced evidence.

## 7. Validation reproduction — all reported results matched

| Validation | Reported | Review reproduction (review worktree) |
|---|---:|---|
| Python compilation | OK | exit 0 |
| Offline-schema module | 12 passed | **12 passed / 0 failed / 0 skipped** |
| Affected tests | 2 passed | **2 passed / 0 failed / 0 skipped** |
| Network-disabled harness | 56 passed, 0 attempts | **56 passed / 0 failed / 0 skipped, NETWORK_ATTEMPTS: 0** |
| Focused CBOM/SBOM suite | 59 passed | **59 passed / 0 failed / 0 skipped** (99 s) |
| Negative probes | explicit | S1/S3/R3-variant all red as designed; shape probe outputs preserved |
| Tamper/missing/hash tests | green | green within the 12-test module |
| `git diff --check` | clean | exit 0 |

Review-copy-only post-run note: one untracked `__pycache__` from `py_compile` inside the
scratch worktree (removed with the worktree; original repository untouched).

## 8. Network-isolation assessment — EFFECTIVE

- Harness patches the complete `requests` I/O surface (`get`, `Session.request`,
  `Session.send`) and counts attempts; P1 proves a live attempt is both blocked and counted.
- The schema-loading path is network-free by construction (loader imports no network library;
  `referencing.Registry` is in-memory; no `filter=` attributes apply), so the blocked surface
  covers every real network path for the behavior under test.
- All new tests additionally assert `guard.attempts == []`.

## 9. Cache disclosure assessment — CONSISTENT, disclosed correctly

Current cache = `c494b680ecd322806d7f3efe0bc06122c2202bf55eefaef360b282e659ec794d` — exactly
the remediation report's disclosed post-refresh value; the disclosed pre-value was
`dab348e44c8484c1…`. The refresh mechanism (scan-driven writes to `data/.vuln_cache.json`
when mandated gates run against the live tree) is a documented project effect (handover rule;
B-1 review R3 precedent), the file remains `M` with identical status shape
(`98fadb83a053b2d8`), and no normalization/revert occurred. The historical refresh moment
itself cannot be replayed (artifact-verified only); the disclosure is consistent with all
available evidence. No action taken (mandate).

## 10. Protected-state verification — PASS

Dirty/untracked set identical to preflight; stash unchanged (1); remote refs 24 unchanged; D-041/V-034
unchanged and still latest; remediation report + historical evidence untouched; handover untouched;
V11 `889170a` untouched; no commit, tag, branch movement, fetch or push by this review; review
worktree removed after use.

## 11. Individual finding dispositions

- **F-CDX16-R2 — `ACCEPT`.** The committed tests now prove: exact ref inventory (content-derived),
  resource mapping, positive resolution through the real path (message-independent), explicit
  failure on unresolvable targets (silent-skip catching), and error-source discrimination —
  each verified by sabotage (S1/S3/Red A) in the review copy. Remaining notes (non-blocking,
  recorded): message-wording coupling (acceptable per §5-recommendation); silent-skip is caught
  by the unresolved-target test specifically (positive tests cannot catch it by construction —
  inherent to positive testing, layered design compensates).
- **F-CDX16-R3 — `ACCEPT`.** The negative regression test exercises the real loader's actual
  `$id` check through public entry points, on temp fixtures only, with the hash gate proven to
  pass before identity rejection (message discrimination), both identity values asserted, and
  two-direction evidence reproduced (accepts-variant red / real green). No remaining gap.

## 12. Overall verdict

**`ACCEPTED`** — both dispositions are ACCEPT on independently reproduced evidence; every
reported validation figure matched exactly (12/2/56/59/0); the network guard is proven
effective; no material validation was unavailable and no required behavior remains unproven.

## 13. Unexecuted checks and limitations

- Full 25–35-minute regression not rerun (focused 59-test set reproduced instead, per the
  review's read-only/cheap-validation policy).
- Historical red-era logs corroborate but were classified separately (§6).
- The cache-refresh moment cannot be replayed (disclosure consistency verified instead).
- Review artifacts: `review_probes.py`, `review_probes_output.txt`, `S1_missing_resource.txt`,
  `S3_silent_skip.txt`, `R3_accepting_variant.txt`, `redA_reproduction.txt`,
  `module_restored.txt`, `affected_tests.txt`, `harness.txt`, `focused_regression.txt`,
  `byte`-n/a.

## 14. Authorization boundary

Read-only review. No integration, no ledger updates (no D-042/V-035), no handover updates, no
push, no remediation, no R3/B-2..B-7. Await separate authorization for the next phase.
