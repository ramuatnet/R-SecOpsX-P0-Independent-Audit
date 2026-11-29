# B3-ID — Phase A Controlled Implementation Report

**Date:** 2026-11-18
**Repo:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` — branch `feature/r2-multiecosystem-graph`
**HEAD at start and end:** `aa4e2bef53fdccbe7010efb7c97e3cdc70d7267e` (verified before and after)
**Authorization:** Phase A only, per `audit_output/B3_ID_PHASE_A_IMPLEMENTATION_CONTRACT.md`
**NO commit, NO push, NO staging** — all changes are working-tree only (not authorized).

---

## 1. Exact four-file change list

| # | File | Type | Change | Insertions only? |
|---|---|---|---|---|
| 1 | `core/finding_identity.py` | NEW (182 lines) | `normalize_code`, `code_digest`, `canonical_path`, `rule_fallback`, `engine_field`, `id_fields`, `uid_for` (with `\|`-free assertion + format assertion), `assign_uids` (adds ONLY `finding_uid`), `sort_key`, `sorted_canonically`, `sort_in_place` | — |
| 2 | `core/analyzer.py` | M | +18 lines: top-level import (hoisted); S2 canonical pre-dedup sort in `build_report_payload` after `adapt_findings`; UID assignment + invariant re-sort after `_finalize_occurrence_integrity`, before `group_by_severity` | YES — zero deletions |
| 3 | `scanner/sast.py` | M | +16 lines: top-level import (hoisted); S1 stable canonical sort of `all_findings` after all engine post-passes, before `group_findings` (sast.py:3028 region) | YES — zero deletions |
| 4 | `tests/test_finding_identity.py` | NEW (403 lines) | T1–T14 acceptance tests with contract-pinned oracle values | — |

`git diff --stat`: `core/analyzer.py | 18 ++`, `scanner/sast.py | 16 ++` — **34 insertions, 0 deletions across the two modified files.** No other file touched.

**Scope-sufficiency:** confirmed — the single payload builder (`build_report_payload`, sole caller `main.py:3904`) covers every consumer; SARIF untouched (Phase A additivity pinned by T10). No stop condition triggered.

## 2. UID specification implemented

```
finding_uid = "b3id1-" + sha256(UTF8("b3id/v1|{engine}|{rule_id}|{canonical_path}|{code_digest}|{ordinal}"))[:32]
```

- Implemented **exactly as contracted**, including the `b3id/v1` version namespace and `|`-delimited token.
- **Authorization §2 note (disclosed decision):** the prompt prefers length-prefixed/canonical-JSON serialization over "ambiguous delimiter concatenation". The contract pins the delimiter token AND every oracle value derives from it; switching serialization would invalidate all contract pins. Unambiguity is guaranteed not by hope but by the normative **`|`-free field assertion** (`_assert_token_safe` raises `ValueError` on any `|` in engine/rule/canonical_path; digest is hex, ordinal is int). If a future v2 token adopts length-prefixing, all pins re-derive — separate authorization.
- No random values, timestamps, worker ids, or arrival information in identity. Format asserted against `^b3id1-[0-9a-f]{32}$` at assignment.

## 3. Oracle test results (T1–T14)

**14/14 PASSED** (standalone run: 14 passed in 1.24s; inside full regression: all 14 counted in the +14).

| Test | Result | Key evidence |
|---|---|---|
| T1 repeat-scan stability | PASS | two full scans of a 7-file tree → identical uid multiset (≥6 rows) |
| T2 worker-count independence | PASS | `workers=1` vs `workers=4` → identical uid **sequence** |
| T3 arrival-order independence | PASS | Scenario A pins (below) + Scenario B: 6 shuffled **file-batch** arrivals → identical rows/snippets/uids |
| T4 CWD independence | PASS | full pipeline from two CWDs → identical |
| T5 line-shift stability | PASS | pinned `TOK_UID0 = b3id1-09bde52221c281601387248b7b1d325e` unchanged at line 58 |
| T6 duplicate-instance separation | PASS | pinned ordinals `09bde522…`/`b54b57ab…` + digest-separated instances `bb595bdc…`/`59376c4f…`; positional-swap limitation asserted honestly |
| T7 rule identity preserved | PASS | same snippet under two rules → distinct uids; fallback chain `vuln_type→title→UNRULED` |
| T8 cross-engine identity | PASS | `scanner.sast` vs `scanner.taint_engine` → distinct stable uids |
| T9 legacy fields unchanged | PASS | `assign_uids` adds ONLY `finding_uid`; `group_key` byte-identical; `fingerprint`/`root_key` formulas verified |
| T10 SARIF identity untouched | PASS | `primaryLocationLineHash == "s.py:5:SSRF_HTTP"`; **no** uid key in SARIF (Phase A non-migration pinned) |
| T11 payload order deterministic | PASS | 3 shuffled builds → identical (rule,file,line,uid) rows; `payload["grouped"]` buckets match |
| T12 no payload mutation | PASS | snapshot-compare: only `finding_uid` added |
| T13 digest oracles | PASS | all contract pins: P1 `7dee58fc…`, P1x `1cd290fd…`, P2 `2dfe2081…`, N1 `42b6ac58/2bc7530c`, N2, N3, N4 (quoted content preserved), N5 `dee9f6e5…`, N6 conflation pinned; adversarial: indentation, token boundaries (`x = -1` ≠ `x -= 1`), command args, file paths, case, semantically-different expressions |
| T14 path oracles | PASS | all §3 pins + prefix-boundary (`target_app2` not relativized) + outside-root non-collision + mount independence (`E:\mirror` → same canonical path) |

**Ordinal stability evidence:** T1–T3, T5, T6 — ordinals are computed within (engine, rule, canonical_path, code_digest) groups ordered by (line, raw snippet); group lines are unique post-L1 (`vuln_type|file|line` collapse), making ordinals arrival-, worker-, and CWD-independent. **Documented limitation (contract §3):** indistinguishable duplicate instances carry no stable distinguishing information — their uids anchor to sorted line position; swapping the instances' positions swaps their uids (T6 asserts this as documented behavior, not a defect).

**Path independence evidence:** T4 (real scans, two CWDs) + T14 (win-slash roots, `./`, case variants, prefix boundary, outside-root fallback, mount copy). No `abspath` anywhere — structural, not incidental.

**Digest normalization evidence:** T13 — the full pinned oracle table reproduced by the implementation, byte-for-byte; adversarial classes from authorization §4 all present.

**Deterministic sorting evidence:** T2/T3/T11 + full regression (below).

**Legacy compatibility evidence:** T9/T10 + Gate-1 suites (rule-count pin 349 test, SARIF codeflows tests, UFIB contract tests — all green).

## 4. THE ONE CONTRACT AMENDMENT (tests-first discovery — disclosed)

**§4 sort key amended from the draft total order `(cp, rule, line, engine, digest, snippet)` to `(canonical_path, line)` under a STABLE sort.**

Discovery: Gate 3 failed `test_corpus_fp_closure_20261022.py::test_vulnerable_twin_row_survives[sast/php-vulnerable.php-PHP_PATH_USER_INPUT_VAR-27-php]` (a test NOT in the 4 known baseline failures). Mechanism confirmed empirically: php-vulnerable.php:27 emits two same-vuln_type rules (`PHP_PATH_USER_INPUT_VAR`, `PHP_INCLUDE_CONCAT_PATH`); L1 collapses them; the survivor was scan-sequential — **deterministic pre-change**. The draft full key re-ordered by rule_id and flipped that previously-deterministic winner, violating the contract's own §7 invariant ("sorting does not change deduplication semantics").

The amendment keys the sort on exactly what removes the ONLY real nondeterminism (the cross-file `as_completed` interleave; the walk itself is already sorted, `core/file_index.py:602`) while Python's stable sort preserves the engine's authoritative intra-file scan order. Consequences:

- Every §7 invariant now holds empirically (membership, dedup semantics, severity classification, root-cause grouping, counts).
- **No uid value changes** — `uid_for` is untouched.
- The contract's O9 line-5 pin was itself an artifact of the draft key's digest ordering (the L1 http/SSRF conflict rule makes the LAST scan-order arrival win for same-line ssrf/http pairs — that IS the pre-change real-pipeline behavior). Recomputed honestly: line-5 uid `df156624…` → `1b33608bfb1c33efbd26ad324937565a`; line-10/line-30 uids **byte-identical** to the contract pins (`1d0e9513…`, `908f4164…`); winner `requests.get(url)` (= pre-change behavior). The corpus twin test now PASSES.
- Same-file same-line ties resolve by scan order — disclosed in the amendment comment inside `sort_key` and in the test file.

**This amendment was implemented, not silently dropped; it is a mechanism detail — every stated determinism PROPERTY of the contract holds.**

## 5. Targeted gate results

| Gate | Population | Result |
|---|---|---|
| Gate 1 | C2-WIN discovery + script rules + `test_v11_security_brain` (rule-count pin 349) + UFIB contracts + SARIF codeflows + VEX/CVSS SARIF | **111/111 PASS** |
| Gate 2 | no-silent-drops + model-artifact + lacework prodtest gaps + report parity ×3 | **116/116 PASS** (9m23s) |
| Gate 3 | 23 remaining scan/payload-caller files (fp-families, corpus closures, entrypoint smoke, evidex, webhook/jira, accuracy layer) | **601 PASS, 1 FAIL** → root-caused (§4) → **all PASS after amendment** |
| Identity suite (final) | T1–T14 | **14/14 PASS** (1.24s) |

No existing test was weakened, deleted, or skipped.

## 6. Full regression + failure-identity diff

| Metric | Baseline (pre-task) | Post-Phase A | Delta |
|---|---|---|---|
| Passed | 5,207 | **5,221** | **+14 = exactly the new T1–T14** |
| Failed | 4 | **4** | **0 new — identical identities** |
| Skipped | 74 | **74** | identical |

Failure identities (both runs — perfect match):
1. `tests/test_corpus_replay.py::test_emitter_check_passes_on_committed_artifacts` — pre-existing SCA/corpus
2. `tests/test_redos_budget.py::test_fr3_s2_one_spinner_thread_envelope` — known environmental flake (R-FR3-2 class)
3. `tests/test_supply_chain_trust_signals.py::test_package_release_date_still_counts_as_freshness` — pre-existing SCA
4. `tests/test_supply_chain_trust_signals.py::test_looks_recent_ignores_missing_and_advisory_dates` — pre-existing SCA

Duration 30:56. **The disclosed row-order change produced zero order-sensitive failures across the 5,225-test suite.**

## 7. Before/after Git status

**Before (session start):** HEAD `aa4e2be`; tracked mods: `audit_output/SAST_OVERNIGHT_EXECUTION_REPORT.md`, `data/.vuln_cache.json`; stash@{0} intact; untracked evidence present.

**After:** HEAD `aa4e2be` (unchanged); staged: **empty**; tracked mods: the same 2 protected files + `core/analyzer.py` + `scanner/sast.py` (my authorized edits, insertions-only); untracked adds: `core/finding_identity.py`, `tests/test_finding_identity.py` (+ this report); stash@{0} intact. `data/.vuln_cache.json` remains modified — it was already modified at session start and test runs exercise the live cache as they always do (documented churn, `analysis/validation/replay.py:35`); I did not touch it directly.

## 8. Known limitations (contract L1–L9, unchanged + confirmed)

1. **L1** whitespace-free equivalence conflates pathological forms (`x - -1` ≡ `x --1`; also space-bearing literals like `"a b.txt"` ≡ `"ab.txt"` — pinned in T13 as a disclosed member of the N6 class).
2. **L2** casefold collapses POSIX case-distinct filenames at the UID layer.
3. **L3** renames change UIDs — **no rename tolerance is claimed or implemented**.
4. **L4** symlinked vs real paths yield different UIDs (lexical-only normalization).
5. **L5** engine-side snippet-extraction changes change digests (source identity changed; AST re-anchoring happens pre-UID, deterministic).
6. **L6** token changes (e.g. trailing-comma reflow) change digests — correct by policy (P1x pin).
7. **L7** report row order changed intentionally (canonical file order); zero regression impact measured.
8. **L8** `detected_at` timestamps still make payloads non-byte-stable (not an identity field; out of scope).
9. **L9** `|`-free field assertion guards token unambiguity.
10. **NEW (amendment):** same-file same-line dedup ties resolve by engine scan order (deterministic); arbitrary same-file input permutations are NOT guaranteed to preserve uid continuity for indistinguishable duplicates — no such guarantee is promised.

## 9. Independent review requirements

1. Verify the §4 amendment rationale (corpus test discovery + mechanism) and accept/reject the recomputed O9 line-5 pin.
2. Verify the §2 serialization decision (delimiter token kept; `|`-free assertion; pins preserved).
3. Re-derive any pin from `tests/test_finding_identity.py` against `core/finding_identity.py`.
4. Confirm the failure-identity diff (§6) against the standing baseline.
5. Standard FF gating applies only after review acceptance; Phase B (9 deferred consumer files) requires separate authorization.

## 10. Verdict

Phase A implemented within the authorized four-file scope, subject to the exact contract with ONE disclosed mechanism amendment (§4 above), all acceptance tests green, full regression with zero new failures and identical failure identities, protected state fully preserved. **No commit or push performed (not authorized). READY FOR INDEPENDENT REVIEW.**
