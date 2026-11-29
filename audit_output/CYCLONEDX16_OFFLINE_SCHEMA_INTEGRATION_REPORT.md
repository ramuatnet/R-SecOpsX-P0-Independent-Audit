# CYCLONEDX16_OFFLINE_SCHEMA_INTEGRATION_REPORT.md

**Task:** strict fast-forward integration of the reviewed CycloneDX 1.6 offline-schema remediation · 2026-11-17
**Status: GIT INTEGRATION COMPLETE — FOCUSED VALIDATION STOPPED ON NEW FAILURE (DEV-1). Not a clean integration; remediation authorization required before the integrated state can be considered validated on fresh checkouts.**

---

## 1. Integration authorization

User authorization (this task): strict fast-forward integration of the exact reviewed commit
`34b07ed8dd15f4b66296636fc8943f773b96735d` only, into `feature/r2-multiecosystem-graph`, on the
recorded review verdict `ACCEPTED_WITH_DISCLOSED_LIMITATIONS` and disposition
`INTEGRATION_READY_WITH_OPEN_LIMITATIONS`. No other commit, no source modification, no
remediation, no push, no deployment.

## 2. Preflight commit and branch verification — ALL PASS

| Check | Result |
|---|---|
| Source branch `fix/cyclonedx16-offline-schema` | `34b07ed8dd15f4b66296636fc8943f773b96735d` (exact reviewed commit) |
| Source parent | `f100e3e493719a79d0901117cf089732475badf8` (exact) |
| Destination `feature/r2-multiecosystem-graph` | `f100e3e493719a79d0901117cf089732475badf8` (exact expected) |
| Strict descendant / FF feasible | `git merge-base --is-ancestor` OK |
| Commits f100e3e..34b07ed | exactly 1; single parent (no merge commit) |
| Changed paths | exactly the six reviewed paths (1 M + 5 A, +7,934/−2) |
| D-040 / V-033 | present exactly once each; hashes `3678caec…` / `d944dfe8…` |
| Disposition report | contains `INTEGRATION_READY_WITH_OPEN_LIMITATIONS` |
| Status hash / cache hash | `98fadb83a053b2d8` / `dab348e44c8484c1` |
| Remotes | `origin` + `audit`, 24 tracking refs — unmodified |
| Stash | 1 entry — untouched |
| Deliverable paths | free (no overwrite) |

Snapshot: `audit_output/cyclonedx16_integration/preflight.txt`.

## 3–4. Exact commits and parent

- Source commit: `34b07ed8dd15f4b66296636fc8943f773b96735d` (unchanged by integration)
- Parent (before and after): `f100e3e493719a79d0901117cf089732475badf8`
- Destination before: `f100e3e493719a79d0901117cf089732475badf8`

## 5. Strict fast-forward command and result — PASS

Performed in an isolated worktree (`git worktree add`, feature branch checked out at exact
`f100e3e`, verified clean — 0 dirty entries):

```
git merge --ff-only 34b07ed8dd15f4b66296636fc8943f773b96735d
→ "Updating f100e3e..34b07ed / Fast-forward", exit 0
```

Full output: `audit_output/cyclonedx16_integration/ff_operation.txt`. The original working tree
was not reset/cleaned/stashed/rebased/checked-out; the cache and `stash@{0}` were not touched.

## 6–7. Post-integration branch pointers and ancestry

- `feature/r2-multiecosystem-graph` = **`34b07ed8dd15f4b66296636fc8943f773b96735d`**
- `fix/cyclonedx16-offline-schema` = `34b07ed…` (unchanged)
- Commit hash preserved: YES (no new commit created; the branch now points at the reviewed object)
- Merge commit created: NO (`rev-list --parents` = 1 parent; `rev-list f100e3e..HEAD` = 1)

## 8. Changed-path verification

`git diff --name-status HEAD^..HEAD` = exactly the six reviewed paths:
`M analysis/validation/sbom_conformance.py` · `A schemas/cyclonedx/1.6/{MANIFEST.json,jsf-0.82.schema.json,schema.json,spdx.schema.json}` · `A tests/test_cyclonedx16_offline_schema.py`. No unrelated files; no untracked files added to the project.

## 9. Focused test commands and actual results — **DEVIATION (stopped)**

Environment: repository Python (3.14.3 / pytest 9.0.3 / jsonschema 4.26.0), isolated worktree at
the integrated destination, `-p no:cacheprovider`, `-B`.

**A. `pytest -q -rfs tests/test_cyclonedx16_offline_schema.py` — FAILED: 4 failed / 4 passed**
(export `testA_8tests.txt`). All four failures share one root error:

```
{'errors': ['schema integrity failure: schema.json sha256
 4b07c1243712ca645b12b76809067201cce0d1008665d74a05ddd6e17c29d144
 != pinned 18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d'],
 'valid': False}
```

**B. the two affected tests — FAILED: 0 passed / 2 failed**, same integrity error (export
`testB_affected.txt`). No skip occurred — both tests executed and failed loudly (fail-safe).

**C. Offline behavior suite — NOT EXECUTED** (stopped per mandate on the new failure).

**D. Focused regression (CBOM/SBOM conformance + serialization) — NOT EXECUTED** (same stop).

### DEV-1 (NEW, discovered by this integration; not covered by F-CDX16-R1..R9)

**Fresh-checkout line-ending smudge breaks the vendored schema hash pins.**

Diagnosis (read-only, exports `ff_worktree_schema_hashes.txt` + the §5 logs):

| Object | schema.json bytes | sha256 | verdict |
|---|---:|---|---|
| Committed blob (`git cat-file blob 34b07ed:…`) | 262,666 | `18f57f74…` | == pin — **repository content correct** |
| Main worktree file (written by the implementation) | 262,666 (0 CR) | `18f57f74…` | == pin |
| Fresh-checkout worktree file | 268,365 (**5,699 CR**) | `4b07c124…` | ≠ pin → loader rejects |

Mechanism: `core.autocrlf=true` (local AND global) smudges LF→CRLF on checkout for text files;
`.gitattributes` exists but leaves `schemas/**` at `text: unspecified / eol: unspecified`, so the
smudge applies. All three schema files are affected in fresh checkouts (spdx `3147b879…` vs pin
`4b345e23…`; jsf `75430715…` vs pin `8bae002c…`; blob hashes of all three == pins exactly).

Impact: on any fresh `git worktree add` / clone on a machine with `core.autocrlf=true` (the
Windows default configuration on this host), **all CycloneDX 1.6 validation fails explicitly**
(schema integrity failure). The behavior is fail-safe — the loader refuses to validate with
smudged bytes; nothing is silently accepted and no network fallback occurs. The remediation as
committed works only where checkout bytes stay LF (the original worktree and byte-preserving
copies of it — which is why the review's green evidence (8/8, 52/52 in a robocopy mirror) and
this failure are consistent, not contradictory).

Honest scope note: the independent review did not catch this — all its reproductions used
byte-preserving environments (main worktree, robocopy mirror, `cp -r` copies); no fresh-checkout
byte verification was performed. That was a coverage gap of the review.

**Remediation class (NOT performed — requires separate authorization):** pin line endings for
the fixture (e.g., `.gitattributes`: `schemas/** -text` or `binary`), verify fresh-checkout bytes
equal the pins, and re-run the focused suite; optionally add a checkout-integrity regression
test. No source/test/fixture was modified by this task.

## 10. Offline behavior verification — NOT EXECUTED (stopped after A/B)

Recorded review evidence (still valid for LF-preserving environments): 52 passed / 0 HTTP;
tampered/missing/wrong-`$id` fail explicitly; external refs resolve offline. Not re-executed at
the integrated destination per the stop condition. Network attempts in THIS run: NOT VERIFIED
(failures occurred at hash verification before guard accounting; last verified count = 0).

## 11. Historical regression baseline distinction

The full-regression figures **27 failed / 5,085 passed / 66 skipped** with failure identity
`f62c7e25` are **historical recorded results** (preserved evidence from the review era). They
were **not** freshly executed post-integration. They remain the baseline; DEV-1's effect on a
fresh full-suite run (where 1.6 validation would fail loudly in the affected tests) has not been
measured.

## 12. Open finding dispositions — preserved unchanged

| Finding | Disposition | Status |
|---|---|---|
| F-CDX16-R1 | ACCEPT_WITH_DISCLOSED_LIMITATION | open-as-accepted |
| F-CDX16-R2 | REMEDIATE_AFTER_INTEGRATION | open — hygiene batch |
| F-CDX16-R3 | REMEDIATE_AFTER_INTEGRATION | open — hygiene batch |
| F-CDX16-R4 | DOCUMENTATION_ONLY | open — docs batch |
| F-CDX16-R5 | DOCUMENTATION_ONLY | open — docs batch |
| F-CDX16-R6 | NO_ACTION_REQUIRED | accepted |
| F-CDX16-R7 | ACCEPT_WITH_DISCLOSED_LIMITATION | open-as-accepted |
| F-CDX16-R8 | NO_ACTION_REQUIRED | preserved |
| F-CDX16-R9 | DOCUMENTATION_ONLY | open — handover update |

No finding was silently closed by integration. R2/R3 remain open for a separately authorized
hygiene batch; R4/R5/R9 remain documentation-only work; R1/R6/R7/R8 retain their accepted
limitations. DEV-1 is NEW and additional to the R-series.

## 13. B-1 unresolved status

Preserved: schema fetch failure produces `valid=False` → assertion failure, not a skip; the skip
path requires `ImportError`; **historical B-1 skip→pass flipper remains UNRESOLVED**. This
integration does not resolve, explain or claim to resolve the historical skip promotion.

## 14. Dirty-state and cache preservation — PASS

Original worktree status hash `98fadb83a053b2d8` and cache hash `dab348e44c8484c1`, both
byte-identical to preflight; all 7 pre-existing dirty/untracked entries intact; `stash@{0}`
untouched (contents never inspected).

## 15. D-040/V-033 preservation — PASS

Byte-identical to post-sync hashes (`3678caec…` / `d944dfe8…`); each header exactly once.

## 16. V11 protection confirmation — PASS

`R-SecOpsX_V11` untouched at `889170ad9dcd89253664699e68453f071fa68646` on `fix/report-integrity`.

## 17. Remote refs unchanged — PASS

24 tracking refs (3 `origin` + 21 `audit`) — no push, no fetch, no remote-configuration change.

## 18. Deviations and limitations

1. **DEV-1 (above): focused validation FAILED (4/8 + 0/2) on fresh-checkout CRLF smudge of the
   vendored schemas; C/D not executed per the stop mandate.** The git integration itself is
   exactly the authorized strict fast-forward; the integrated state is functionally valid only
   in LF-preserving environments until DEV-1 is remediated (separate authorization).
2. Focused suite was intentionally not expanded; the full regression was not run (mandate).
3. The isolated integration worktree was removed after use (outputs preserved; the failure is
   deterministically reproducible from any fresh checkout).
