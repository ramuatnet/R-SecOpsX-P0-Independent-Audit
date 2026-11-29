# CYCLONEDX16_R2_R3_TEST_REMEDIATION_REPORT.md

**Task:** F-CDX16-R2 / F-CDX16-R3 test-quality remediation (test-only) · 2026-11-17
**Verdict: `PASS_WITH_DISCLOSED_LIMITATIONS`** (all gates green; disclosures in §9)
**Commit:** `74c451578b2ed8000f9ee83c11d2194358406f05` on `feature/r2-multiecosystem-graph`
**Evidence:** `audit_output/cyclonedx16_r2_r3_test_remediation/`

---

## 1. Baseline

Branch `feature/r2-multiecosystem-graph` @ `d695aa2732cb3ccc28991c335635a22e88ab6316`,
parent `34b07ed8dd15f4b66296636fc8943f773b96735d`; ledgers at D-041 / V-034; status hash
`98fadb83a053b2d8`; pre-task cache `dab348e44c8484c1`; stash 1; remotes 24; V11 `889170a`.
Preflight passed with no discrepancies.

## 2. Exact files changed

- `tests/test_cyclonedx16_offline_schema.py` (+148, insertions only — no existing assertion
  changed or removed). **Nothing else.** Production loader, schemas, pins, MANIFEST,
  `.gitattributes` (incl. DEV-1), ledgers, reports and handover untouched (verified:
  `git diff --stat -- analysis/ schemas/ .gitattributes` empty).

## 3. Finding-to-test mapping

| Finding | Test(s) |
|---|---|
| F-CDX16-R2 | `test_external_refs_resolve_offline` (strengthened) + `test_external_ref_inventory_and_local_resolution` (new) + `test_unresolved_external_ref_fails_explicitly` (new) |
| F-CDX16-R3 | `test_wrong_schema_id_is_rejected_by_loader` (new) |

## 4. Test design (derived from the repository, not assumed)

Derived facts: loader `_load_vendored_schema_16(base_dir=None)` raises `RuntimeError`
("vendored schema missing"/"schema integrity failure"/"schema identity failure"); the `$id`
check compares `bom["$id"]` to `manifest["canonical_id"]`; external refs are exactly
`spdx.schema.json` (license id) and `jsf-0.82.schema.json#/definitions/signature`; resource ids
are the two `http://cyclonedx.org/schema/…` URIs; resolution failure surfaces as
`Unresolvable: <target>`; jsf/spdx verdicts surface as
`… is not valid under any of the given schemas`.

- **R2 condition coverage:** (1) exact ref inventory asserted from the loaded schema; (2)
  resource-id mapping asserted; (3) resolution through the real `_cyclonedx_schema_check`
  path proven by positive verdicts reachable only via dereference (spdx `Apache-2.0` id doc →
  True; URI-algorithm jsf signature doc → True — the URI form sidesteps the known jsf oneOf
  quirk and is the schema's documented proprietary-algorithm form); (4) inventory assertion
  fails if an expected ref is missing; (5) `test_unresolved_external_ref_fails_explicitly`
  retargets the jsf ref to `nonexistent.schema.json` on a tmp copy (manifest hash updated) and
  requires explicit failure naming the bogus target — a silently-skipping resolver would return
  `valid=True` and fail the test; (6) strengthened `test_external_refs_resolve_offline` now
  requires errors to come from vendored-schema evaluation (`is not valid under any of the given
  schemas`) and forbids `Unresolvable` shapes; (7) all runs under `_NetworkGuard` with
  `attempts == []`.
- **R3:** tmp copy of the fixture with the schema `$id` replaced by `http://evil.example/…`
  and the manifest hash updated so the SHA-256 gate passes and the **`$id` check is the
  rejecting authority**; asserts `pytest.raises(RuntimeError, match="schema identity failure")`
  with both identity strings in the message, and explicit `{"valid": False, errors:
  ["schema identity failure…"]}` (no skip shape) through the public path with zero network
  attempts. Fails if the loader accepts the incorrect `$id`. Production fixture untouched
  (tmp_path only).

## 5. Red-first evidence (scratch worktree at `d695aa2`; integrated tree untouched)

- **Gap demo (R2):** with a simulated unresolved-ref loader (empty resources),
  the OLD assertion set evaluates `(False, ['Unresolvable: jsf-0.82.schema.json#/definitions/signature'])`
  → **old assertions PASS despite zero resolution** (`shape_probe_output.txt`) — the weakness.
- **Red A:** under the same sabotage, all three R2 tests **FAIL** (`redA_r2_unresolved_sabotage.txt`,
  3 failed).
- **Red B:** against a scratch-only identity-check-disabled loader variant, the R3 test
  **FAILS** (`DID NOT RAISE`) (`redB_r3_id_check_disabled.txt`, 1 failed).
- **Green:** after restoring the scratch loader, module **12 passed / 0 failed / 0 skipped**
  (`green_module_scratch.txt`). Defect simulations existed only in the scratch worktree and
  were restored (`git checkout`) before the green run; production was never modified.

## 6. Validation gates (in the integrated tree, post-change)

| # | Gate | Result |
|---|---|---|
| 1 | `python -I -m py_compile tests/test_cyclonedx16_offline_schema.py` | exit 0 |
| 2 | full module `pytest -q …` | **12 passed / 0 failed / 0 skipped** (was 9; +3 new tests) |
| 3 | two affected nodeids | **2 passed / 0 failed / 0 skipped** |
| 4 | network-disabled harness | **56 passed / 0 failed / 0 skipped, NETWORK_ATTEMPTS: 0** (12 module + 44 CBOM; was 53 = 9+44) |
| 5 | focused CBOM/SBOM regression (4 modules) | **59 passed / 0 failed / 0 skipped** — exact parity with the recorded 59 baseline |
| 6 | negative probes | bogus-license-id → invalid; missing ref resource → `Unresolvable: spdx.schema.json`; invalid ref target → `Unresolvable: nonexistent…`; wrong `$id`/version → `schema identity failure`; hash-lie → `schema integrity failure` — all explicit (`gate6_negative_probes.txt`) |
| 7 | tampered/missing/hash-integrity tests | green within gate 2 (12/12) |
| 8 | `git diff --check` | exit 0 (clean; only the standard autocrlf CRLF notice) |

Exact commands and outputs preserved in the evidence directory. No test was skipped or left
inconclusive.

## 7. Network-disabled proof

Harness (blocks and counts `requests.get`/`Session.request`/`Session.send` — the module's
entire network surface) over the full module + both CBOM suites: 56 passed,
`NETWORK_ATTEMPTS_DURING_RUN: 0`. All new tests additionally assert `guard.attempts == []`.

## 8. Production immutability + DEV-1 intact

`git diff` over `analysis/`, `schemas/`, `.gitattributes` = empty; the commit touches only the
test file. DEV-1 behavior intact (gate 2 includes the DEV-1 guard test; `.gitattributes`
unchanged). F-CDX16-R1..R9 dispositions otherwise unchanged; B-1 flipper remains UNRESOLVED
(not addressed by this batch).

## 9. Remaining limitations / disclosures

1. **Cache content refreshed by the mandated gate runs** (`dab348e44c8484c1` →
   `c494b680ecd32280…`): the established scan-driven `data/.vuln_cache.json` refresh that
   occurs when the required validations run against the live tree (documented project effect —
   handover: "Cache content may change during scan-driven gates"; B-1 review R3 precedent).
   The file's status state is preserved (`M`, never edited/normalized/reverted); status hash
   `98fadb83a053b2d8` byte-identical. Not manually restored per standing rules.
2. The strengthened error-content assertion pins jsonschema message wording
   (`is not valid under any of the given schemas`); a future jsonschema major-version message
   change would need a wording update (test-only).
3. The jsf `oneOf` quirk (F-CDX16-R6) remains; the positive jsf proof deliberately uses the
   URI-algorithm form to stay quirk-independent.
4. Report and evidence files remain untracked (project convention; also keeps the recorded
   dirty-state shape byte-identical) — the commit contains the authorized test file only.

## 10. Verdict

**`PASS_WITH_DISCLOSED_LIMITATIONS`** — both findings have meaningful committed regression
coverage, all gates pass, red-first demonstrated in both directions, production untouched.
