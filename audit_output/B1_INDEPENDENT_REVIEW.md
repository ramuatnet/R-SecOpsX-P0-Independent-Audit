# B1_INDEPENDENT_REVIEW.md

**Independent review of the B-1 diagnostic truncation remediation — 2026-11-17 · read-only**
**Subject:** commit **`f100e3e493719a79d0901117cf089732475badf8`** on `fix/b1-diagnostic-truncation`
(parent **`20542e319e4c102163ecb04cc30ca258cf33bc82`** = current `feature/r2-multiecosystem-graph` HEAD;
NOT integrated, NOT pushed).
**Independence:** pre-fix code materialized fresh via `git show 20542e3:<path>` into
`audit_output/b1_review/scratch/prefix_ws/` (never from implementation artifacts); all executions
re-run by this review; evidence confined to `audit_output/b1_review/`. No source, test, fixture,
ledger, or ref modified (one disclosed incidental: §12).

---

## Verdict: **ACCEPTED_WITH_DISCLOSED_LIMITATIONS**

The core implementation is correct and complete: all **33** corrected sites are genuine
display-only truncations (independently verified line-by-line — 33/33 pure slice-removal pairs,
zero semantic lines touched), all **32** excluded sites are correctly excluded (4 classes
re-derived from source), the census's arithmetic closes (65 = 33 + 32 = 38 numeric + 8 variable +
19 caps), red-first independently reproduced (5 failed / 2 passed pre-fix), post-fix tests 7/7,
every distinct display-output pattern behaviorally verified pre/post fix, semantic invariance
proven structurally and on real corpora (pre/post oracle decisions identical), and the full
regression reproduces **27/5,076/67 with a six-way byte-identical `f62c7e25`**. Remaining
limitations are non-blocking: (R1) the implementation report's count labels are inaccurate
("39"/"10 oracles"/"E3 7") although the substance is right; (R2) the committed behavioral tests
cover 1 of 5 display-expression forms (the reviewer behaviorally verified all 5; the structural
pin covers all sites); (R3) the mandated scan-driven gates refreshed `data/.vuln_cache.json`
content (visible state byte-identical); (R4) one disclosed S3 flake event — assessed as the
registered R-FR3-2 environmental sensitivity, B-4 remains open.

## 1. Findings (ranked)

| ID | Severity | Finding |
|---|---|---|
| **R1** | **Low (documentation accuracy)** | Count labels in the implementation report/commit message/census summary are wrong: "**39** numeric-slice sites" (actual **38**, independently recounted per file: go 3, cargo 4, pnpm 8, nodegoat 2, gradle 6, nuget 2, rubygems 3, poetry 2, maven 2, uv 2, yarn 4); "**10 oracles**" (actual **11** files carry qualified sites — the assessment's `sorted(...)[:5]`-only grep missed nodegoat's 2 plain-list/inner-sample sites, hence its "nodegoat: 0" and the "10"); census "E3 … **7** sites" header (actual **8** sites listed and verified — 4+1+8+19 = 32 excluded). Substance (33 corrected / 32 excluded / 65 inspected) independently verified correct and complete; every changed line justified. Same class as F-RG2-R3 / F-R5-1R → record-correct at the completion milestone. |
| **R2** | **Low (test-coverage limitation)** | The committed `tests/test_oracle_diagnostics.py` behaviorally covers **1 of 5** distinct display-expression forms (sorted-set lines, via gradle/maven/cargo/go) + the structural pin; forms 2–5 (plain-list, list-sample, dict-items, tuple-sample) are pinned structurally only. This review behaviorally verified all 5 forms pre/post (§8), and the structural pin makes reintroduction detectable anywhere — but the "behavioral coverage for every distinct output pattern" bar is met by tests+review combined, not by committed tests alone. |
| **R3** | **Info (disclosed incidental)** | `data/.vuln_cache.json` **content** hash changed during the review (3c14fdda… → 4d85afbc…) because the mandated Phase E/H gate executions (scan-driven tests) refresh the runtime cache — inherent to running the required validations (identical behavior in every prior gate run in this project). The file's visible state is preserved (still `M`, never edited/normalized/reverted); `git status --porcelain` byte-identical (98fadb83a053b2d8). No manual modification performed. |
| **R4** | **Info (external risk, not B-1)** | S3 flake event (§9): the registered R-FR3-2 thin-headroom sensitivity materialized once in the implementation's first ReDoS run; not reproduced anywhere since; **B-4 remains OPEN** (this review does not reclassify it). |

## 2. Commit and branch verification (Phase A — `b1_review/logs/preflight.txt`)

| Check | Verified |
|---|---|
| HEAD / branch | `f100e3e493719a79d0901117cf089732475badf8` on `fix/b1-diagnostic-truncation` ✓ |
| Parent | `20542e319e4c102163ecb04cc30ca258cf33bc82` exact ✓ |
| Feature branch | `feature/r2-multiecosystem-graph` @ `20542e3` — untouched ✓ |
| Integration/push | `branch -r --contains HEAD` = **0** — never pushed ✓ |
| Commit stat | 12 files = **11 oracle files + 1 new test file**, +280/−33 ✓ |
| Metadata | author `R-SecOpsX <noreply@local>`, 2026-11-17 10:56:20, subject `fix(oracle): preserve complete diagnostic evidence output` ✓ |
| Dirty state | pre-existing 7 entries; pre-review hashes recorded (cache + status) |

## 3. Independent pre-fix reconstruction (Phase B)

Pre-fix oracles materialized via `git show 20542e3:tools/oracle_*.py` (11 files) into a scratch
workspace; the **committed** test file executed against them independently (not the
implementation's `red_run.txt`):

```
5 failed, 2 passed
FAILED test_gradle_long_missing_collection_displays_all_entries
FAILED test_maven_long_missing_collection_displays_all_entries
FAILED test_cargo_long_missing_collection_displays_all_entries
FAILED test_go_long_missing_collection_displays_all_entries
FAILED test_no_display_truncation_slices_remain_in_oracle_diagnostics
```

**Red-first claim independently reproduced.** Pre-fix long-collection behavior additionally
established directly: the four oracles displayed **5 of 8** tuples beside count 8 (the defect),
and the go/cargo/nodegoat sample forms displayed 3-of-8 / 3-of-8 / 5-of-8 (§8).

## 4. Full census (Phase C) — independent recount

| Category | Count (independent) | Class | Disposition |
|---|---|---|---|
| Numeric slices `[:digit]` — display | **33** | display-only truncation | **CORRECTED** (all 33 verified slice-removal pairs) |
| Numeric slices — semantic (pnpm:373/374/376/377 tuple-membership) | **4** | classification logic | excluded E1 (md5-identical pre/post) |
| Numeric slices — parsing (rubygems:134 `line[:1]`) | **1** | parser | excluded E2 (md5-identical pre/post) |
| Variable-bound slices (cargo:44, pnpm:58/71/300, yarn:226/255, rubygems:63, gradle:94) | **8** | parsing/string manipulation | excluded E3 (untouched) |
| Collection caps `if len(samples) < 5` (nodegoat 4, pnpm 3, uv 3, yarn 3, rubygems 3, poetry 3) | **19** | collection-time | excluded E4 (verified from code: only counters + ≤5 samples retained — full identity sets NOT retained internally → checks 2&3 fail; full display would require an evidence-collection change) |
| **TOTAL inspected** | **65** | | **33 corrected + 32 excluded** ✓ |

Post-fix state: exactly **5** numeric slices remain (the 4 semantic + 1 parsing) — the structural
pin asserts precisely this inventory. The `samples` caps' exclusion rationale independently
confirmed from the actual code (append-guarded sample lists; counts computed separately).

## 5. Oracle-count discrepancy — RESOLVED

**11 oracle tool files exist** (`tools/oracle_*.py`), and **all 11** carry qualified display
sites (the commit touches all 11). The "10 oracles" figure originated in the assessment
(`B1_B7_HYGIENE_BACKLOG_ASSESSMENT.md`: "10 of 11 oracles … nodegoat 0") because its grep
`sorted(...)[:5]` matched only the sorted-set idiom — nodegoat's sites are `unstamped[:5]`
(plain-list) and `sorted(got)[:3]` (inner sample), which the census's exhaustive
`[:digit]` sweep caught. The correct mapping: **11 oracles / 33 sites**; "10" is a
grep-artifact miscount carried into the implementation report and commit message (finding R1).

## 6. All 33 corrections and exclusion analysis (Phase C/D)

Every corrected site re-verified against the five qualification checks (display-only; full
evidence retained; full display possible; consumers compatible — test assertions are
substring-prefix based and preserved; no accounting dependency — `ok`/exit read full sets).
Exclusion spot-checks: pnpm:373-377 confirmed as `r[:3] in set(x[:3] ...)` **membership
computation** (changing = classification change); rubygems:134 indentation parsing; E3 slices
all parser/string manipulation; E4 caps verified collection-side (evidence discarded at
collection). **No qualifying site missed** (exhaustive sweep both commits); **no semantic or
parsing slice modified** (md5 equality + 0 hits on `ok/exit/expected/fingerprint/build_edge`
lines in the diff).

## 7. Diff and semantic-invariance findings (Phase D)

- **33/33 changed-line pairs are pure slice-suffix removals** (programmatic: `re.sub(r'\[:\d+\]', '', old) == new` for all 33).
- **0 diff lines** touch `ok =`, `sys.exit`, expected-set construction, fingerprints, confidence,
  `build_edge`, or imports — oracle decision logic and independence byte-unchanged.
- Semantic exclusion lines byte-identical pre/post (md5: pnpm region SAME, rubygems:134 SAME).
- `analysis/`, `core/`, `reporting/`, `scanner/` — **0 files touched** → extraction, CDX/SPDX,
  join outputs code-identical by construction.
- Worktree implementation files == commit (`git diff f100e3e -- tools/ tests/` = empty).

## 8. Test review and independent execution (Phase E)

Design reviewed: long-collection round-trip vs module-API sets (no fabricate/omit/duplicate),
zero + small preservation, determinism (double-run identity), consumer-prefix compatibility
(the established `WRONG (VERIFIED):   0` / `MISSING (VERIFIED): 0` / `ORACLE RESULT: PASS`
strings), shared structural pin with exclusion allowlist (protects both directions). Post-fix
**7/7** independently executed. Red-first independently reproduced (§3). Test-side arithmetic
correction checked: `full[5:]` → `full[:5]` correctly yields 3 missing (the pre-fix failure
there was a test bug, correctly disclosed, not a manufactured failure).
**Behavioral coverage of every distinct output pattern (review-mandated) — verified at review
time:**

| Display form | Pattern | Pre-fix | Post-fix | Where |
|---|---|---|---|---|
| sorted-set f-string (24 sites) | 1 | 5-of-8 | 8-of-8 | committed tests (4 oracles) + §3 |
| plain-list (nodegoat `unstamped`) | 2 | **5-of-8** | **8-of-8** | review spot-check (crafted LOCK+CLEAN) |
| list-sample (go `miss_malformed`) | 3 | **3-of-8** | **8-of-8** | review spot-check |
| dict-items (cargo `amb_bad.items()`) | 4 | **3-of-8** (line 228 ch) | **8-of-8** (573 ch) | review spot-check |
| tuple-sample (nodegoat `sorted(got)`) | 5 | **3-of-8** | **8-of-8** | review spot-check |

Committed-test behavioral coverage spans pattern 1 only (finding R2); patterns 2–5 are
structurally pinned + reviewer-behaviorally verified.

## 9. ReDoS flake assessment (Phase F)

1. Initial failure output **exists and matches** the disclosure exactly: `AssertionError: rows
   over the 250 ms budget under 8-spinner load: [{'rule_id': 'NODE_PROTOTYPE_POLLUTION_MERGE',
   'cpu_ms': 281.25, …}]` (`b1/logs/gate_redos.txt`).
2. Rerun evidence exists: S3 standalone PASS ×2 (10.89–11.88 s), module rerun 25/25
   (`gate_redos_rerun.txt`).
3. Full regressions: **no S3 failure** in either the implementation run or this review's
   independent run (27/27 baseline identities only).
4. B-1 changed **zero** measurement/redos/core files (diff file-list proof).
5. **Classification: intermittent environmental sensitivity** (the registered R-FR3-2
   thin-headroom class — worst historical row 218.8 ms at 1 spinner ≈ 1.15× headroom; the
   F-R3 5MB flake precedent). NOT a B-1 correctness issue; NOT an unresolved defect in B-1;
   **B-4/R-FR3-2 remains OPEN** (this review does not reclassify it, modify the test, or touch
   budgets — and the S3 event is itself evidence for the B-4 study-or-disclose decision).

## 10. Full regression identity comparison (Phase G)

Independent full regression (byte-preserving flags, main worktree for corpus availability):
**27 failed / 5,076 passed / 67 skipped in 1648.44 s (27:28)**; S3 not in the failure set.
Normalized failure identities: **27/27, sha256 `f62c7e25`, byte-identical SIX-WAY** —
baseline `h1_ff` artifact == F-RG-1 impl == F-RG-1 review == F-RG-1 FF == B-1 impl == **B-1
review (this run)**. No new/disappeared identities (byte comparison, not counts).

## 11. Mockito and Micrometer verification (Phase H)

Independently re-run at the review: mockito **103 VERIFIED / 0 WRONG / 0 MISSING** (exit 0);
micrometer **516 VERIFIED / 0 WRONG / 0 MISSING** (all classes) **ORACLE RESULT: PASS** —
matching the claims. **Semantic classification unchanged:** production extractors untouched
(file-list proof), and pre-fix vs post-fix oracles produce **identical decisions** on the real
stored payloads (mockito 0/2 exit 1 both; micrometer 0/516 exit 1 both — pre == post exactly).
Downstream reproduced: W1 **43/43**, npm canonical hash **`67e638d8`** byte-exact, W1 payload
**0 CDX / 0 SPDX** gradle entries (probe constraint edge unchanged) — CDX/SPDX/join semantics
unchanged by construction (exporters untouched) and re-verified at runtime.

## 12. Worktree integrity (Phase I — `b1_review/logs/integrity.txt`)

Branch/HEAD unchanged; feature @ `20542e3`; `git status --porcelain` **byte-identical**
(98fadb83a053b2d8); all four permanent ledgers **unchanged** (hashes match the pre-B-1
assessment-era values — no ledger update, per mandate); 0 remote refs contain HEAD; only
`audit_output/b1_review/` created by this review. **Disclosed incidental (R3):** the cache
file's *content* hash changed (mandated scan-driven gates refresh `data/.vuln_cache.json`;
visible state preserved; no manual edit/normalization — the prohibited acts were never
performed).

## 13. Residual limitations

1. R1: report count labels (39/10/E3-7) require record correction at the completion milestone.
2. R2: committed behavioral tests cover 1 of 5 display forms (review closed the gap at review
   time; structural pin covers all sites).
3. R3: cache content refresh by mandated gates (disclosed).
4. R4: R-FR3-2/B-4 remains open (out of B-1 scope by authorization).
5. E4 exclusion means some sample-list diagnostics still show ≤5 collected samples (by design;
   future design decision).

## 14. Verdict statement and integration recommendation

**ACCEPTED_WITH_DISCLOSED_LIMITATIONS.** `f100e3e` is a faithful, minimal, presentation-only
remediation of the systemic diagnostic truncation defect: 33/33 corrections justified, 32/32
exclusions correct, semantic invariance proven, red-first reproduced independently, all 5
display patterns behaviorally verified, and the regression identity baseline holds six-way
(`f62c7e25`). **Integration recommendation: SAFE TO FAST-FORWARD** `f100e3e` into
`feature/r2-multiecosystem-graph` (FF-able, single commit on the verified base) — subject to a
separate explicit integration authorization; this verdict does **not** authorize merge, push,
production, B-2..B-7, or R3. Recommended alongside integration: record-correct the R1 count
labels in the completion milestone's ledger entries (do not rewrite the commit).

**Review stopped here as instructed.**
