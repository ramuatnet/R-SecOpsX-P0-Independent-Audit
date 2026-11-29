# B3-ID Phase A — Independent Implementation Review

**Date:** 2026-11-19
**Repo:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` — branch `feature/r2-multiecosystem-graph`, HEAD `aa4e2bef53fdccbe7010efb7c97e3cdc70d7267e` (verified)
**Mode:** STRICTLY READ-ONLY. No files modified by this review (this report is a new untracked file, the established read-only deliverable pattern). No Git state change. V11 not accessed.
**Review basis:** actual sources re-inspected; all probes re-run independently in-memory/temp (`%TEMP%\b3id_review_probes.py`); regression re-run fresh in this session. The implementation report was NOT trusted — every claim re-derived.

---

## Verdict: **APPROVED** — safe to proceed to post-implementation acceptance

(With six additive disclosure items in §"New findings" — documentation-grade, no correction required, no code change authorized or needed.)

---

## 1. Files under review — source-vs-report verification

All four files re-read in full; `git diff` hunks inspected line-by-line:

| Report claim | Independent verification | Result |
|---|---|---|
| analyzer.py +18 / sast.py +16, insertions-only | `git diff` = 0 deleted lines in both files; hunks are exactly the import + S2 + UID/re-sort (analyzer) and import + S1 (sast) | CONFIRMED |
| S1 placement after all post-passes, before `group_findings` | sast.py hunk immediately precedes `grouped = group_findings(all_findings)` | CONFIRMED |
| S2 placement before `deduplicate`; UID after `_finalize_occurrence_integrity`, before `group_by_severity` | analyzer.py hunks match | CONFIRMED |
| Only new finding field is `finding_uid` | T12 (snapshot-compare) + code read of `assign_uids` | CONFIRMED |
| One discrepancy found | S1 uses local `target` (`Path(target_path)`, sast.py:2872), not the raw parameter — correct in effect (target_root = the scan root as passed; T1/T4 empirically green) | NOTED, correct |

## 2. UID algorithm

- `b3id1-` prefix + `b3id/v1` namespace + SHA-256 truncated to 32 hex: verified in source and reproduced by probe (`uid_for` recomputation matches every pinned value in the test file).
- **Validation before serialization:** `_assert_token_safe` raises `ValueError` on `|` in engine/rule/canonical_path — probe-confirmed for all three; digest is hex by construction (sha256 hexdigest); ordinal int-coerced; final uid asserted against `^b3id1-[0-9a-f]{32}$`.
- **Delimiter collision possibilities:** `|` inside paths is impossible on Windows (illegal filename char) but legal on POSIX → **fail-loud ValueError at uid assignment** (fail-closed, contract-compliant: "fail explicitly rather than silently producing ambiguous identities"). Classified Low (POSIX-only, loud, pre-hash).
- **Missing/empty components:** missing engine → `"unknown"`, missing rule → `"UNRULED"` (probe-confirmed); empty snippet → `sha256("")` = `e3b0c442…` deterministic; empty canonical path yields adjacent separators but the token still splits into exactly 6 parts — unambiguous.
- **Unicode input:** snippet digests are UTF-8-stable (probe-confirmed); casefold() semantics deterministic. NEW DISCLOSURE (§"New findings" N-1): NFC/NFD filename normalization forms are NOT unified — the same logical filename in different normalization forms yields different canonical paths and thus different uids (byte-proven: `caf\xc3\xa9.py` vs `cafe\xcc\x81.py`). Deterministic per byte form; Low.

## 3. Ordinal stability — precise semantics (probe-characterized)

| Operation | Effect on existing instance uids |
|---|---|
| Repeated identical scans / worker counts / batch arrival | **stable** (T1–T3, re-verified independently 14/14) |
| Insert indistinguishable duplicate BELOW (higher line) | stable |
| Insert indistinguishable duplicate ABOVE (lower line) | **existing uids shift** — the pre-existing instance re-binds to the next ordinal (probe: line-10 instance's uid changed to the ordinal-1 value) |
| Delete a duplicate above | returns to its earlier ordinal (probe-confirmed reversible) |
| Same file+rule, several instances | ordinal = sorted (line, snippet) position |
| Distinct findings, same line, different rules | separate groups, each ordinal 0, distinct uids (probe-confirmed) |

**Sharpened limitation (N-2):** ordinal identity is positional for indistinguishable duplicates — uid VALUES can be re-bound to a DIFFERENT instance when positions shift (the inserted-above probe produced the same uid string for a different line). No continuity is claimed or achievable without stable distinguishing information. Documentation-grade; consistent with the contract's §3 disclosure.

## 4. Sorting amendment — critical review: VINDICATED

- **Original failure reproduced with a disposable in-memory fixture:** the php:27 twin pair (two same-vuln_type rules, one line) under the DRAFT full key → survivor `PHP_INCLUDE_CONCAT_PATH` (flips the previously-deterministic scan-order winner); under the AMENDED stable `(canonical_path, line)` key → `PHP_PATH_USER_INPUT_VAR` (= natural scan-order survivor). The implementation report's amendment rationale is independently confirmed, not assumed.
- **Same-file/same-line ordering:** stable sort preserves engine emission order (P-A + T3 Scenario A).
- **Cross-file determinism:** T3 Scenario B (6 batch shuffles → identical outcomes) re-verified.
- **Multi-engine same file/line:** regex findings append before taint findings per file (`results += taint_analyze(...)`, sast.py:2884) — emission order deterministic; stable sort preserves it.
- **Worker-count independence:** T2 re-verified (workers=1 vs 4 → identical sequences).
- **Dedup winner preservation / no membership change:** P-A + full regression (5,207 pre-existing passes preserved — see §8 arithmetic).
- **"Is engine scan order actually deterministic?" — verified at source, not assumed:** per-file emission iterates `REGEX_RULES` (annotated `list`, sast.py:150) and `COMPILED_ENTERPRISE_RULES`/`ENTERPRISE_RULES` (list comprehensions, sast.py:197/208/212 — order-preserving; the only set (`_php_ws_kill`) is membership-filtering, not iteration). YAML-loaded rule lists preserve document order. No set iteration in any finding-emission path → **deterministic across processes** (no PYTHONHASHSEED exposure).

## 5. Digest normalization — adversarial review

7 probe classes all behaved as designed: PS command arguments differ ✓; comment-content differences differ ✓; comment whitespace-only differences same ✓; escape-sequence vs real tab differ (different source bytes — correct) ✓; SQL fragments differ ✓; `if x in y:` ≡ `if xiny:` conflated (N6 disclosed class — by design) ✓; Python indentation same ✓. Case-sensitivity, URLs, paths covered by T13 pins (re-verified green).

**Collision taxonomy (as required):** 128-bit truncation collisions are probabilistically negligible (birthday bound ≈ 2⁶⁴ findings). Normalization collisions are the DISCLOSED, pinned whitespace-policy class (N5/N6, L1) — deterministic, by-design, enumerated in the contract; no UNEXPECTED normalization collision was found by this review.

## 6. Canonical path — adversarial review

Windows/POSIX separators, CWD independence, mount-root independence, case-folding, prefix-boundary safety, relative/absolute, outside-root: all re-verified (T14 green + probes). NEW probes: UNC path (`//server/share/…`) → lexical absolute fallback, deterministic, no crash; drive-relative (`C:src/a.py`) kept lexical (CWD-independent; unreachable from the scanner, which emits absolute resolved paths); **symlink divergence empirically confirmed on this box** (via-real → `real.py`, via-link → `link.py` → different uids — lexical-only by construction AND by measurement). No rename tolerance claimed. N-1 (NFC/NFD) disclosed above.

## 7. Legacy compatibility

- `fingerprint` (analyzer.py:674 region), `root_key` (core/deduplicator.py), all `group_key` producers: **outside every diff hunk; the two modified files contain 0 deleted lines** — formulas untouched.
- `reporting/sarif_export.py` **not modified at all** (absent from `git status`); T10 pins `primaryLocationLineHash == "s.py:5:SSRF_HTTP"` and asserts NO uid key in SARIF.
- Historical reports: no rewrite/migration code exists anywhere in the diff — additive only.
- Legacy behavior gates re-verified green (rule-count 349 pin, SARIF codeflows, UFIB contracts — within the 111-test Gate 1).

## 8. Regression evidence — independently re-run in THIS review session

| Run | Passed | Failed | Skipped | Duration |
|---|---|---|---|---|
| Pre-Phase-A baseline | 5,207 | 4 | 74 | — |
| Implementation-session run | 5,221 | 4 | 74 | 30:56 |
| **This review's independent re-run** | **5,222** | **3** | **74** | 31:25 |

Identity suite re-run independently: **14/14 PASS** (1.19s).

**Failure node IDs (exact):**
- Baseline: `tests/test_corpus_replay.py::test_emitter_check_passes_on_committed_artifacts`; `tests/test_redos_budget.py::test_fr3_s2_one_spinner_thread_envelope`; `tests/test_supply_chain_trust_signals.py::test_package_release_date_still_counts_as_freshness`; `tests/test_supply_chain_trust_signals.py::test_looks_recent_ignores_missing_and_advisory_dates`
- Review re-run: the same list **minus** `test_redos_budget::test_fr3_s2_one_spinner_thread_envelope`, which PASSED this time.

Classification evidence for that delta: the redos test is the documented environmental timing flake of the S2 thread-CPU envelope (R-FR3-2 class; historical record: 281ms vs 250ms budget, "NOT reproducible", previously flaky at baseline — it is listed among the baseline 4 failures in the C2-WIN session and flaked in earlier sessions pre-Phase-A). It measures thread-CPU excess in a spinner window — a mechanism Phase A cannot influence (no change to regex_budget, timing windows, or thread scheduling). Its passing in one run and failing in others is the pre-existing flake signature, NOT an identity/ordering regression.

- **No new failures:** every failure in both post-Phase-A runs is a baseline failure identity.
- **No lost passing tests:** arithmetic — 5,222 − 14 (new T1–T14) = 5,208 ≥ 5,207 baseline passes; the implementation-session run was 5,221 − 14 = 5,207 exactly. All pre-existing passes preserved in both runs.
- **No changed skip identities:** 74 = 74 in both runs; a skip↔pass substitution would necessarily change the passed count, which it does not. (Honest limitation: skip NAME-level baselines were never historically captured; the arithmetic bound is the available identity evidence.)

## 9. Git and protected-state verification

HEAD `aa4e2be` unchanged ✓ · branch `feature/r2-multiecosystem-graph` ✓ · staged empty (`git diff --cached` = 0 entries) ✓ · tracked mods = exactly the 2 protected files + the 2 authorized code files ✓ · insertions-only ✓ · stash@{0} intact (`WIP on fix/dependency-quarantine-edge-join: d39b2aa`) ✓ · untracked evidence preserved (all prior audit_output artifacts + fixtures + the three B3-ID documents) ✓ · V11 not accessed (all work in `R-SecOpsX_P0_AUDIT` paths only) ✓.

## 10. Verified strengths / defects / follow-up

**Strengths (independently verified):** the identity algorithm is deterministic and validated fail-closed at every component boundary; the ordinal mechanism is exactly as disclosed; the §4 amendment is correct (failure mechanism reproduced AND the fix proven winner-preserving); scan-order determinism is structural (list-based rule tables), not assumed; legacy identity formulas are untouched (insertions-only, mechanically verified); SARIF is provably un-migrated; the full regression delta is fully explained (±1 = the documented environmental flake).

**Technical defects requiring correction: none.**

**New findings (all additive disclosures, no correction required):**

| ID | Finding | Severity | Disposition |
|---|---|---|---|
| N-1 | NFC/NFD unicode filename forms not unified → different uids for the same logical filename across normalization forms | Low | document in limitations (deterministic per byte form) |
| N-2 | Ordinal positional identity: uid VALUE re-binds to a different instance when duplicates insert above (sharpened statement of the disclosed limitation) | Low | document; no continuity promised — correct per contract |
| N-3 | POSIX filenames containing `\|` raise ValueError at uid assignment (fail-loud; impossible on Windows) | Low | document as intended fail-closed behavior |
| N-4 | Symlink-vs-real-path divergence empirically confirmed (lexical-only) | Low | already disclosed (L4); now evidence-backed |
| N-5 | `assign_uids` computes `id_fields` twice per finding (harmless double sha256) | Info | optional cleanup in a later phase; no behavior impact |
| N-6 | Skip NAME-level baseline never historically captured; count + arithmetic bound used instead | Info | capture `-rs` skip identity list at the next baseline for future diffs |

**Required follow-up tests:** none blocking. Recommended (non-blocking): a regression capture of the `-rs` skip-identity list (N-6), and one T-test extension pinning the N-2 insertion-shift semantics if triage consumers later depend on uid continuity.

**Phase A can be accepted:** YES — proceed to post-implementation acceptance. No implementation changes were made or are authorized by this review.