# Full Regression Run — tasks.md §11 Evidence

**Date:** 2026-11-17 · **Command (documented):** `python -m pytest tests/ -q --tb=no -rf` (repo root, host config preserved)

## 1. Feasibility/safety check (performed before the run)

- The command is the documented, historically-recorded full-regression invocation (last recorded in `OVERNIGHT_MASTER_EXECUTION_REPORT.md` and the F-R3-era gates: ~19–35 min, exit 1 = the 27 registered baseline failures).
- Safety verified: local-only execution; no push/fetch/remote change; protected V11 untouched (read-only re-check mid-run: `889170a` unchanged); stash untouched; pre-existing dirty/untracked set preserved (only documented scan-driven effects expected on `data/.vuln_cache.json`).
- Pre-run capture: HEAD `40c0b4b`; cache sha256[:16] `c494b680ecd32280`; status count 146 (all entries accounted: pre-existing set + this session's authorized evidence).

## 2. Result

| Metric | Value |
|---|---|
| Duration | **1780.87 s (29:40)** |
| Exit code | 1 (= the 27 registered baseline failures — baseline-normal, per the documented convention) |
| Counts | **27 failed / 5,089 passed / 66 skipped** (5,182 collected) |
| Failure identities | **27/27 byte-identical to the established baseline** (`audit_output/h1_ff/logs/ff_failure_ids_norm.txt`, sha256[:16] `f62c7e25` — comparator: `compare_identities.py`, COMPARE_EXIT=0) |
| Skips | 66 = the named deterministic base (zero schema skips) |

## 3. Count reconciliation vs the 27/5,085/66 baseline (exact)

The 5,085-baseline was recorded at `34b07ed` (CycloneDX era). Since then, exactly **4 test functions** were added — none by tonight's commits:

| Source | Tests |
|---|---|
| `d695aa2` (DEV-1) | `test_schema_fixture_checkout_bytes_and_attributes` (+1) |
| `74c4515` (F-CDX16-R2/R3) | `test_external_ref_inventory_and_local_resolution`, `test_unresolved_external_ref_fails_explicitly`, `test_wrong_schema_id_is_rejected_by_loader` (+3) |
| Tonight's 4 commits (`77f21f4`..`40c0b4b`) | **+0** (R5 touched 2 comment lines only) |

⇒ 5,085 + 4 = **5,089 passed, exact reconciliation.** Note: the previous full regression carrying these 4 tests was **never run** — V-035 explicitly recorded it `[NOT-EXECUTED]` (the focused 59-test suite was substituted). This run therefore completes that gap: all 4 new tests **passed in the full-suite context**, identities unchanged.

## 4. Documented side effects

- `data/.vuln_cache.json` refreshed by scan-driven tests: sha256[:16] `c494b680ecd32280` → `56581588bc89bd5d` (rule-permitted, dirty-state shape unchanged — same disclosure class as D-042/V-035).
- Status count 146 → 149: the +3 are this session's own evidence subdirectories created between the pre-run capture and the post-run count (`overnight_nov17/{gap13,publication,regression}/`) — **no pytest-created scratch, no test/fixture path modified** (the only tracked modification remains the cache file; verified by full status enumeration post-run).

## 5. Comparison with baseline — verdict

**BASELINE-IDENTICAL:** failure set 27/27 byte-identical (`f62c7e25`), skip set deterministic-identical (66, zero schema skips), passed delta fully attributed to the 4 documented test additions. **No new failures, no identity drift, no suppressed failures.** The suite ran unmodified (no test/source change by the overnight work other than the authorized comment-only R5 commit, validated separately pre/post at 56/56).

## 6. Reproduction

```
cd "D:\Data\Code test\R-SecOpsX_P0_AUDIT"
python -m pytest tests/ -q --tb=no -rf > audit_output/overnight_nov17/regression/full_run.log 2>&1
python -I audit_output/overnight_nov17/regression/compare_identities.py
```

Raw log preserved: `audit_output/overnight_nov17/regression/full_run.log` (includes the `-rf` FAILED lines used for the identity comparison).
