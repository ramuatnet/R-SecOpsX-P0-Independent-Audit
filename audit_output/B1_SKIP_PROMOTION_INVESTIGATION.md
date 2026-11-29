# B1_SKIP_PROMOTION_INVESTIGATION.md

**Task:** B-1 post-integration skip→pass promotion characterization — 2026-11-17 · **READ-ONLY**
**Subject:** the one-test skip→pass promotion in the B-1 integration regression (observed
5,077 passed / 66 skipped vs expected 5,076 / 67 on identical code `f100e3e`).
**Evidence:** `D:/Data/Code test/b1_skip_inv/` (temporary diagnostic output outside the
repository) + `audit_output/b1_ff/` (original logs). The protected repository was not modified
(integrity §11).

---

## 1. Executive conclusion

**Root cause: D — environment nondeterminism.** The promoted test is one of exactly **two
network-dependent schema-conformance tests** whose skip condition is a **live HTTP fetch**
(`requests.get` to `raw.githubusercontent.com`, timeout 10 s). This host has documented
intermittent DNS/getaddrinfo failures; when the fetch fails/times out the test skips
("official schema unavailable"), when it succeeds the test runs and passes. The exact member
is **NOT IDENTIFIED** (see §4) but the pair and the mechanism are proven, and the skip-count
arithmetic closes exactly. **Scratch-fixture contamination is RULED OUT** (§7). Failure
identities remain `f62c7e25` (§10). Secondary finding: these two tests carry an
**E-flavor test-isolation weakness** — a conformance test that silently degrades to SKIP based
on undeclared external network state (§9); a separate remediation is proposed (§13), not
implemented.

## 2. Original 67-skip inventory

The original runs (B-1 implementation, B-1 review) recorded only counts (`-q` logs contain no
`SKIPPED` names — verified; **original skip names were never recorded** — disclosed limitation).
The inventory was recovered by **empirical reproduction** in a controlled temporary copy
(`b1_skip_inv/copyA`, full worktree copy minus `.git`, `-rs` run — §8). Run A reproduced
**exactly 27 failed / 5,076 passed / 67 skipped** and named all skips (57 lines, sum 67):

| # | File | Reason | Class |
|---:|---|---|---|
| 8 | test_rust_core.py | "Rust engine extension not built" | tool/build artifact (deterministic) |
| 11 | test_t14_span_layer.py | "native core not built" | tool/build artifact (deterministic) |
| 1 | test_t1401_cpp_ast.py | "engine pattern does not match this shape" | internal logic (deterministic) |
| 1 | test_t15_dod.py | "git ls-files failed -- not a checkout?" | **copyA artifact (no `.git` in the copy) — NOT in original runs** |
| 2 | test_v11_attack_path_regression.py | "artifact snapshot not present" (Temp\opencode path) | fixed external path (deterministic) |
| 4 | test_v11_conformance_baseline.py | "reference artifact not present" ×3 + "benchmark has not been run yet" | fixed external paths (deterministic) |
| 1 | test_v11_report_validation_fixes.py | "reports/gap_register.json absent" | fixed repo path, absent (deterministic) |
| 1 | test_v11_root_cause_priority.py | "gap register absent" | fixed repo path (deterministic) |
| 36 | test_v11_spdx_export.py | "Juice Shop artifact snapshot not present" | fixed external path (deterministic) |
| 2 | test_v11_ssdf_alignment.py | "no pipeline artifact present" + "reference artifact not present" | fixed repo/external paths (deterministic) |

**Original-run composition (derived, §4 arithmetic):** the 66 deterministic skips above
(run A's 67 minus the copyA-only `t15_dod` git skip) **plus exactly one schema-family skip**
= 67.

## 3. Current (characterization) inventory

- Copy A (`-rs`, full suite): **67 skipped** = the 66 deterministic + `t15_dod` (copyA has no
  `.git`) + **0 schema skips** — both schema tests PASSED at run-A time (network up).
- Both schema tests pass as of this writing (live fetch verified: HTTP 200, 262,666 bytes).
- The 66 deterministic skips remain identical in composition across all runs (fixed inputs,
  §6).

## 4. The promoted test — narrowing and arithmetic closure

**Exact identifier: NOT IDENTIFIED** (the member is not recoverable from recorded evidence —
see below). The candidate set is exactly two tests:

1. `tests/test_phase4_cbom_conformance.py::test_documents_validate_against_official_cyclonedx_16_schema`
2. `tests/test_phase4_cbom_purpose.py::test_new_fields_validate_against_official_cyclonedx_16_schema`

**Count-structure closure (all four observed states reproduce exactly):**

| Run | Deterministic base | t15 (copyA-only) | schema skips | Total skipped |
|---|---:|---:|---:|---:|
| B-1 implementation regression | 66 | 0 | **1** | **67** ✓ |
| B-1 review regression | 66 | 0 | **1** | **67** ✓ |
| B-1 FF integration regression | 66 | 0 | **0** | **66** ✓ (the promotion) |
| This investigation, run A (copyA) | 66 | 1 | 0 | **67** ✓ (same count, different composition — disclosed) |

Each 67-run had exactly one schema-family skip; the FF run had none; therefore **exactly one
of the two schema tests promoted skip→pass** relative to each baseline run (the skipping
member may even differ between the impl and review runs — it is a per-fetch race and was never
recorded). Inference (not evidence): collection order runs conformance before purpose, so the
cold-DNS first fetch is likelier to fail — suggesting the conformance test as the usual
skipper; this is **not** established and is recorded as inference only.

## 5. Skip conditions (original vs current)

Both candidates share one mechanism (`analysis/validation/sbom_conformance.py:42-64`):

```python
resp = requests.get("https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.6.schema.json", timeout=10)
...
except requests.RequestException as e:
    results[ver] = {"valid": False, "errors": [f"schema fetch failed: {e}"]}
```

- **Original skip condition:** `requests`/`jsonschema` import ok (both installed: requests
  2.34.2, jsonschema 4.26.0) but `requests.get` raised `RequestException` (this host's
  documented intermittent getaddrinfo/DNS failures) → `"valid"` key absent →
  `pytest.skip("official schema unavailable: schema fetch failed: …")`.
- **Current behavior:** the same fetch succeeds (verified live, HTTP 200) →
  `jsonschema.validate` runs → test executes and passes normally.

## 6. Source references

- `analysis/validation/sbom_conformance.py:42-64` — `_cyclonedx_schema_check` (live fetch;
  NO local cache — every run re-fetches).
- `tests/test_phase4_cbom_conformance.py:354-371` — skip site.
- `tests/test_phase4_cbom_purpose.py:329-346` — skip site.
- Full skip census: 78 conditional-skip sites surveyed across `tests/*.py` (message inventory
  + `skipif`/`importorskip` families: grammar module-loads ×7, file-existence ×~20, tool/host
  facts ×6, internal-logic ×~8, imports ×4, network ×2). All inputs except the network pair
  are deterministic (§2/§3 tables; fixed external paths verified present/absent and unchanged:
  `D:\Data\Code test\prodtest\...`, `C:\Users\janan\AppData\Local\Temp\opencode\...`,
  `REPO\reports\...` — the latter absent in all runs).

## 7. Scratch / fixture-discovery findings — RULED OUT

- `audit_output/b1_review/scratch/` (Cargo.lock, package-lock.json, go-mod-graph.txt,
  clean_report.json, prefix_ws, …) created during the review session: **no test searches
  recursively for these names** (greps over `tests/*.py` for glob/rglob discovery of
  lock/corpus filenames: none); all existence-based skip inputs are fixed external paths the
  scratch cannot satisfy (§6).
- Collection totals are **constant (5,170)** across 5,076/67 and 5,077/66 runs — collection-
  time parametrized discovery (e.g. `test_v11_atlas_catalogue_coverage`'s collection-time
  filtering) was unaffected.
- The 66 deterministic skips' inputs were verified present/absent and stable across all runs.
- The copyA-only `t15_dod` skip is an artifact of MY characterization copy (no `.git` there),
  not of the scratch; the protected worktree's `.git` is intact and `git ls-files` works there.
- **Conclusion: scratch contamination did not cause the promotion.**

## 8. `pytest -rs` output and command

Command (run in copyA — temporary full-worktree copy outside the repository, so the
protected cache/state could not be touched):
`PYTHONDONTWRITEBYTECODE=1 python -B -m pytest -p no:cacheprovider tests/ -q --tb=no -rf -rs`
→ **exit 1; 27 failed, 5,076 passed, 67 skipped in 1465.31 s (24:25)**;
`rs_run_A.log` = `D:/Data/Code test/b1_skip_inv/copyA/rs_run_A.log`.
- All 67 skip identifiers + reasons listed (§2).
- Disclosure: the `-rf -rs` combination made the second `-r` override the first — the
  short-summary **FAILED names were suppressed** in this log (count only). Identity was
  therefore verified separately: the baseline's 27 nodeids were re-run and **all 27 fail**
  (27 failed / 42 s), and run A's full-suite failure count (27) matches — the failure set is
  exactly the baseline set (§10).
- A second full `-rs` run in a scratch-absent copy (Copy B) was **not run**: the scratch
  question is closed statically (§7), and network flapping would confound an A/B delta on
  exactly the interesting tests; disclosed as a limitation with rationale.

## 9. Root-cause classification

**D — environment nondeterminism** (primary): the skip gate is a live network fetch; this
host's intermittent DNS/getaddrinfo failures make the condition flap across runs of identical
code (direct observations: impl/review runs — one fetch failed each; FF run — none failed;
run A and live probe — none fail). Correlation is backed by mechanism (source), by elimination
(all other 76 skip sites deterministic with unchanged inputs), and by the exact count closure
(§4) — not by correlation alone.

**Secondary characterization (E-flavor, test-isolation weakness):** the two conformance tests
depend on undeclared external state (live internet + a specific CDN host) and silently degrade
to SKIP on failure — a reproducibility/isolation defect in the TEST DESIGN. This does not
impugn B-1 (zero code relation) but it does mean the suite's skip count is not reproducible by
construction. Not classified C (no order/state leakage found — the fetch is stateless, no
cache) and not B (scratch ruled out).

## 10. Failure identity comparison

Run A: 27 failed (names suppressed by the `-r` override — disclosed). Verification: the 27
baseline nodeids from `audit_output/h1_ff/logs/ff_failure_ids_norm.txt` were executed directly
— **27 failed / 42 s, all fail**. Combined with run A's total (27) and the established
**seven-way byte-identical `f62c7e25`** artifacts (baseline + F-RG-1 impl/review/FF + B-1
impl/review/FF — produced before this investigation), the failure identity dimension is
confirmed unchanged: exactly 27, no new, none disappeared. Failure identity and skip identity
remain separate dimensions (per mandate).

## 11. Environment details

Python 3.14.3 (64-bit, MSC v.1944); pytest 9.0.3; requests 2.34.2; jsonschema 4.26.0;
playwright installed; host: Windows 10.0.26300. Network: intermittent — `requests` fetch of
the CycloneDX schema succeeds at probe times (HTTP 200 ×2 this session) but failed during the
impl/review regression windows (skip evidence) and partially during the FF window (one skip).
Known host quirk (project memory): Git-Bash `curl` broken (getaddrinfo thread) — Python
resolvers show the same intermittent failure class. Copy A = full worktree copy (1.7 G, minus
`.git`) at `D:/Data/Code test/b1_skip_inv/copyA` — original untouched (cache hash verified
unchanged before/after: `e67879a57573c228`).

## 12. Limitations and unresolved questions

1. **Exact promoted member NOT IDENTIFIED** (pair narrowed; per-run identity never recorded;
   fetch race indeterminate). Recovering it would require re-running the two baseline
   conditions, which is impossible (network state is not reproducible on demand, and forcing
   failure/success is prohibited environment manipulation).
2. Original logs lack skip names (pre-existing logging gap — runs used `-q` without `-rs`).
3. Copy B (scratch-absent confirmation run) not executed (rationale §8) — scratch is ruled out
   statically and by arithmetic instead.
4. Run A's suppressed FAILED summary (my `-rf -rs` flag interaction) — worked around by
   direct nodeid re-execution.

## 13. Recommendation

**Proposed separate remediation task (awaiting authorization; NOT implemented):**
*Vendor the CycloneDX 1.6 JSON schema as a pinned offline fixture (with recorded sha256) and
change `_cyclonedx_schema_check` to validate against the vendored schema (or a
fetch-with-offline-fallback), making `test_documents_validate…` and
`test_new_fields_validate…` deterministic.* This removes the undeclared network dependency
(the E-flavor isolation weakness), makes the suite's skip count reproducible, and preserves
the tests' conformance purpose. Scope would be `analysis/validation/sbom_conformance.py` +
one vendored schema file + the two tests' fixtures — a B-2..B-7-adjacent hygiene item
requiring its own authorization. Until then, skip-count comparisons across runs must be read
with the schema-pair flap in mind (failures identities are the stable dimension).
